package org.bouncycastle.cms.test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.security.AlgorithmParameters;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.RC2ParameterSpec;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.AuthenticatedData;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RC2CBCParameter;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAttributeTableGenerator;
import org.bouncycastle.cms.CMSAuthenticatedData;
import org.bouncycastle.cms.CMSAuthenticatedDataGenerator;
import org.bouncycastle.cms.CMSAuthenticatedDataParser;
import org.bouncycastle.cms.CMSAuthenticatedDataStreamGenerator;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSRuntimeException;
import org.bouncycastle.cms.CMSTypedStream;
import org.bouncycastle.cms.DefaultAuthenticatedAttributeTableGenerator;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceCMSMacCalculatorBuilder;
import org.bouncycastle.cms.jcajce.JceKEKAuthenticatedRecipient;
import org.bouncycastle.cms.jcajce.JceKEKRecipientInfoGenerator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.io.Streams;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

/**
 * SEAL-2026-W6J5N: for the CBC-MACs des-ede3-cbc and rc2-cbc the IV travels in the macAlgorithm parameters, and without
 * authenticated attributes the MAC input is the content alone (RFC 5652 sec. 9.2), so nothing protects the IV: XORing
 * the same difference into the IV and the first content block leaves the MAC unchanged. A non-zero IV is now refused
 * without authenticated attributes, on generation and on receipt, unless
 * "org.bouncycastle.cms.allow_unauthenticated_cbc_mac_iv" is set; the generator writes a zero IV by default. Also the
 * RFC 5652 sec. 9.3 content-type attribute check that travels in the same patch.
 * <p>
 * Ported from the sealed bcpkix-jdk18on 1.78+sp2p2 NewAuthenticatedDataTest (JUnit 3) as JUnit 4 for the BCFIPS
 * provider; the sibling's thread-local property override (not in bc-fips Properties) is a system property here.
 */
public class SealCMSAuthenticatedDataCbcMacTest
{
    @Before
    public void setUp()
    {
        SealTestUtil.installProvider();
        System.getProperties().remove(CMS_ALLOW_UNAUTHENTICATED_CBC_MAC_IV);
    }

    private static SecretKey kek128()
        throws Exception
    {
        KeyGenerator kg = KeyGenerator.getInstance("AES", SealTestUtil.BC);
        kg.init(128);
        return kg.generateKey();
    }

    private static final String CBC_MAC_IV_REFUSED = "CBC-MAC with a non-zero IV requires authenticated attributes";

    private static final String CMS_ALLOW_UNAUTHENTICATED_CBC_MAC_IV = "org.bouncycastle.cms.allow_unauthenticated_cbc_mac_iv";

    private static final byte[] PAYMENT = Strings.toByteArray("PAY 100 EUR TO ALICE, ACCOUNT 42");

    private static final ASN1ObjectIdentifier[] CBC_MACS = { CMSAlgorithm.DES_EDE3_CBC, CMSAlgorithm.RC2_CBC };

    @Test
    public void testCBCMacDefaultIVIsZero()
        throws Exception
    {
        SecretKey kek = kek128();
        for (int i = 0; i != CBC_MACS.length; i++)
        {
            byte[] enc = generateKek(kek, new JceCMSMacCalculatorBuilder(CBC_MACS[i]).setProvider(SealTestUtil.BC), false);

            byte[] iv = getCBCMacIV(AuthenticatedData.getInstance(ContentInfo.getInstance(enc).getContent()).getMacAlgorithm());
            Assert.assertTrue(org.bouncycastle.util.Arrays.areAllZeroes(iv, 0, iv.length));

            Assert.assertTrue(verifyKek(enc, kek, false));
            Assert.assertTrue(verifyKek(enc, kek, true));
        }
    }

    /*
     * Without authenticated attributes the MAC input is the content alone (RFC 5652 sec. 9.2). A CBC-MAC
     * starting from the IV in macAlgorithm then verifies a message whose IV and first content block are
     * changed by the same difference, so a non-zero IV is refused.
     */
    @Test
    public void testCBCMacIVForgeryRejected()
        throws Exception
    {
        SecretKey kek = kek128();
        for (int i = 0; i != CBC_MACS.length; i++)
        {
            byte[] enc = generateKek(kek, new JceCMSMacCalculatorBuilder(CBC_MACS[i]).setProvider(SealTestUtil.BC), false);
            byte[] forged = forgeFirstBlock(enc, Strings.toByteArray("PAY 999 "), false);

            try
            {
                new CMSAuthenticatedData(forged, new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build());
                Assert.fail("forged CBC-MAC IV accepted");
            }
            catch (CMSException e)
            {
                Assert.assertEquals(CBC_MAC_IV_REFUSED, e.getMessage());
            }

            try
            {
                new CMSAuthenticatedDataParser(forged, new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build());
                Assert.fail("forged CBC-MAC IV accepted by parser");
            }
            catch (CMSException e)
            {
                Assert.assertEquals(CBC_MAC_IV_REFUSED, e.getMessage());
            }
        }
    }

    /*
     * Adding a digestAlgorithm, without authenticated attributes, must not take the parser past the IV check.
     */
    @Test
    public void testCBCMacIVForgeryWithDigestAlgorithmRejected()
        throws Exception
    {
        SecretKey kek = kek128();
        byte[] enc = generateKek(kek, new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(SealTestUtil.BC), false);
        byte[] forged = forgeFirstBlock(enc, Strings.toByteArray("PAY 999 "), true);

        // the in-memory class refuses the structure itself: digestAlgorithm and authAttrs go together
        try
        {
            new CMSAuthenticatedData(forged, new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build());
            Assert.fail("forged CBC-MAC IV accepted");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Malformed content.", e.getMessage());
        }

        // the parser refuses it when the message MAC is read first...
        try
        {
            verifyKek(forged, kek, true);
            Assert.fail("digestAlgorithm without authenticated attributes accepted by parser");
        }
        catch (IOException e)
        {
            Assert.assertEquals("authAttrs presence inconsistent with digestAlgorithm presence", e.getMessage());
        }

        // ...and the recipient MAC refuses it when asked for first
        CMSAuthenticatedDataParser ad = new CMSAuthenticatedDataParser(forged, new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build());
        RecipientInformation recipient = (RecipientInformation)ad.getRecipientInfos().getRecipients().iterator().next();
        Streams.drain(recipient.getContentStream(new JceKEKAuthenticatedRecipient(kek).setProvider(SealTestUtil.BC)).getContentStream());
        try
        {
            recipient.getMac();
            Assert.fail("digestAlgorithm without authenticated attributes accepted by recipient");
        }
        catch (CMSRuntimeException e)
        {
            Assert.assertEquals("AuthenticatedData has a digestAlgorithm but no authenticated attributes", e.getMessage());
        }
    }

    /*
     * Messages BC wrote before the change carry a random IV: refused by default, readable with the property set.
     */
    @Test
    public void testCBCMacLegacyIVProperty()
        throws Exception
    {
        SecretKey kek = kek128();
        for (int i = 0; i != CBC_MACS.length; i++)
        {
            byte[] enc;
            System.setProperty(CMS_ALLOW_UNAUTHENTICATED_CBC_MAC_IV, "true");
            try
            {
                enc = generateKek(kek, new JceCMSMacCalculatorBuilder(CBC_MACS[i]).setProvider(SealTestUtil.BC)
                    .setAlgorithmParameters(randomIVParameters(CBC_MACS[i])), false);

                Assert.assertTrue(verifyKek(enc, kek, false));
                Assert.assertTrue(verifyKek(enc, kek, true));
            }
            finally
            {
                System.getProperties().remove(CMS_ALLOW_UNAUTHENTICATED_CBC_MAC_IV);
            }

            try
            {
                verifyKek(enc, kek, false);
                Assert.fail("legacy CBC-MAC IV accepted without the property");
            }
            catch (CMSException e)
            {
                Assert.assertEquals(CBC_MAC_IV_REFUSED, e.getMessage());
            }
        }
    }

    /*
     * With authenticated attributes the content is bound through messageDigest, so a non-zero IV is still accepted.
     */
    @Test
    public void testCBCMacIVWithAuthAttrs()
        throws Exception
    {
        SecretKey kek = kek128();
        for (int i = 0; i != CBC_MACS.length; i++)
        {
            byte[] enc = generateKek(kek, new JceCMSMacCalculatorBuilder(CBC_MACS[i]).setProvider(SealTestUtil.BC)
                .setAlgorithmParameters(randomIVParameters(CBC_MACS[i])), true);

            byte[] iv = getCBCMacIV(AuthenticatedData.getInstance(ContentInfo.getInstance(enc).getContent()).getMacAlgorithm());
            Assert.assertFalse(org.bouncycastle.util.Arrays.areAllZeroes(iv, 0, iv.length));

            Assert.assertTrue(verifyKek(enc, kek, false));
            Assert.assertTrue(verifyKek(enc, kek, true));
        }
    }

    /*
     * RFC 5652 sec. 9.3: with authAttrs the content-type attribute MUST be present and match eContentType.
     */
    @Test
    public void testContentTypeAttributeChecked()
        throws Exception
    {
        SecretKey kek = kek128();
        JceCMSMacCalculatorBuilder hmac = new JceCMSMacCalculatorBuilder(PKCSObjectIdentifiers.id_hmacWithSHA256).setProvider(SealTestUtil.BC);

        byte[] enc = generateKek(kek, hmac, true);
        Assert.assertTrue(verifyKek(enc, kek, false));
        Assert.assertTrue(verifyKek(enc, kek, true));

        byte[] relabelled = relabel(enc, PKCSObjectIdentifiers.id_ct_TSTInfo);
        for (int stream = 0; stream != 2; stream++)
        {
            try
            {
                verifyKek(relabelled, kek, stream == 1);
                Assert.fail("relabelled eContentType accepted");
            }
            catch (CMSRuntimeException e)
            {
                Assert.assertEquals("content-type attribute value does not match eContentType", e.getMessage());
            }
        }

        CMSAuthenticatedDataGenerator adGen = new CMSAuthenticatedDataGenerator();
        adGen.addRecipientInfoGenerator(new JceKEKRecipientInfoGenerator(new byte[]{ 1, 2, 3 }, kek).setProvider(SealTestUtil.BC));
        adGen.setAuthenticatedAttributeGenerator(new CMSAttributeTableGenerator()
        {
            public AttributeTable getAttributes(Map parameters)
            {
                return new DefaultAuthenticatedAttributeTableGenerator().getAttributes(parameters).remove(CMSAttributes.contentType);
            }
        });
        byte[] noContentType = adGen.generate(new CMSProcessableByteArray(PAYMENT), hmac.build(),
            new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build().get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256))).getEncoded();
        for (int stream = 0; stream != 2; stream++)
        {
            try
            {
                verifyKek(noContentType, kek, stream == 1);
                Assert.fail("missing content-type attribute accepted");
            }
            catch (CMSRuntimeException e)
            {
                Assert.assertEquals("AuthenticatedData missing or malformed content-type authenticated attribute", e.getMessage());
            }
        }
    }

    /*
     * RecipientInformation.getMac() refuses a non-zero CBC-MAC IV without authenticated attributes by itself,
     * even for a message that was parsed while legacy IVs were allowed.
     */
    @Test
    public void testCBCMacIVCheckedByRecipientMac()
        throws Exception
    {
        SecretKey kek = kek128();
        DigestCalculatorProvider digProv = new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build();
        for (int i = 0; i != CBC_MACS.length; i++)
        {
            CMSAuthenticatedData ad;
            CMSAuthenticatedDataParser adParser;
            System.setProperty(CMS_ALLOW_UNAUTHENTICATED_CBC_MAC_IV, "true");
            try
            {
                byte[] enc = generateKek(kek, new JceCMSMacCalculatorBuilder(CBC_MACS[i]).setProvider(SealTestUtil.BC)
                    .setAlgorithmParameters(randomIVParameters(CBC_MACS[i])), false);
                byte[] forged = forgeFirstBlock(enc, Strings.toByteArray("PAY 999 "), false);

                // with legacy IVs allowed the forgery verifies: the IV is not covered by the MAC
                Assert.assertTrue(verifyKek(forged, kek, false));
                Assert.assertTrue(verifyKek(forged, kek, true));

                ad = new CMSAuthenticatedData(forged, digProv);
                adParser = new CMSAuthenticatedDataParser(forged, digProv);
            }
            finally
            {
                System.getProperties().remove(CMS_ALLOW_UNAUTHENTICATED_CBC_MAC_IV);
            }

            RecipientInformation recipient = (RecipientInformation)ad.getRecipientInfos().getRecipients().iterator().next();
            byte[] content = recipient.getContent(new JceKEKAuthenticatedRecipient(kek).setProvider(SealTestUtil.BC));
            Assert.assertTrue(Strings.fromByteArray(content).startsWith("PAY 999 "));
            try
            {
                recipient.getMac();
                Assert.fail("forged CBC-MAC IV accepted by recipient");
            }
            catch (CMSRuntimeException e)
            {
                Assert.assertEquals(CBC_MAC_IV_REFUSED, e.getMessage());
            }

            recipient = (RecipientInformation)adParser.getRecipientInfos().getRecipients().iterator().next();
            Streams.drain(recipient.getContentStream(new JceKEKAuthenticatedRecipient(kek).setProvider(SealTestUtil.BC)).getContentStream());
            try
            {
                recipient.getMac();
                Assert.fail("forged CBC-MAC IV accepted by streaming recipient");
            }
            catch (CMSRuntimeException e)
            {
                Assert.assertEquals(CBC_MAC_IV_REFUSED, e.getMessage());
            }
        }
    }

    /*
     * The streaming generator writes a zero CBC-MAC IV by default, refuses a non-zero one without authenticated
     * attributes, and still accepts one with them.
     */
    @Test
    public void testCBCMacIVStreamGenerator()
        throws Exception
    {
        SecretKey kek = kek128();
        DigestCalculatorProvider digProv = new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build();
        for (int i = 0; i != CBC_MACS.length; i++)
        {
            CMSAuthenticatedDataStreamGenerator adGen = new CMSAuthenticatedDataStreamGenerator();
            adGen.addRecipientInfoGenerator(new JceKEKRecipientInfoGenerator(new byte[]{ 1, 2, 3 }, kek).setProvider(SealTestUtil.BC));

            try
            {
                adGen.open(new ByteArrayOutputStream(), new JceCMSMacCalculatorBuilder(CBC_MACS[i]).setProvider(SealTestUtil.BC)
                    .setAlgorithmParameters(randomIVParameters(CBC_MACS[i])).build());
                Assert.fail("non-zero CBC-MAC IV accepted by stream generator without authenticated attributes");
            }
            catch (CMSException e)
            {
                Assert.assertEquals(CBC_MAC_IV_REFUSED, e.getMessage());
            }

            ByteArrayOutputStream bOut = new ByteArrayOutputStream();
            OutputStream out = adGen.open(bOut, new JceCMSMacCalculatorBuilder(CBC_MACS[i]).setProvider(SealTestUtil.BC).build());
            out.write(PAYMENT);
            out.close();

            byte[] enc = bOut.toByteArray();
            byte[] iv = getCBCMacIV(AuthenticatedData.getInstance(ContentInfo.getInstance(enc).getContent()).getMacAlgorithm());
            Assert.assertTrue(org.bouncycastle.util.Arrays.areAllZeroes(iv, 0, iv.length));
            Assert.assertTrue(verifyKek(enc, kek, false));
            Assert.assertTrue(verifyKek(enc, kek, true));

            bOut = new ByteArrayOutputStream();
            out = adGen.open(bOut, new JceCMSMacCalculatorBuilder(CBC_MACS[i]).setProvider(SealTestUtil.BC)
                .setAlgorithmParameters(randomIVParameters(CBC_MACS[i])).build(),
                digProv.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)));
            out.write(PAYMENT);
            out.close();

            enc = bOut.toByteArray();
            Assert.assertTrue(verifyKek(enc, kek, false));
            Assert.assertTrue(verifyKek(enc, kek, true));
        }
    }

    private static byte[] generateKek(SecretKey kek, JceCMSMacCalculatorBuilder macBuilder, boolean withAuthAttrs)
        throws Exception
    {
        CMSAuthenticatedDataGenerator adGen = new CMSAuthenticatedDataGenerator();
        adGen.addRecipientInfoGenerator(new JceKEKRecipientInfoGenerator(new byte[]{ 1, 2, 3 }, kek).setProvider(SealTestUtil.BC));

        if (withAuthAttrs)
        {
            return adGen.generate(new CMSProcessableByteArray(PAYMENT), macBuilder.build(),
                new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build().get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256))).getEncoded();
        }
        return adGen.generate(new CMSProcessableByteArray(PAYMENT), macBuilder.build()).getEncoded();
    }

    /*
     * Read the content through the KEK recipient and compare the recipient's MAC with the message's, in memory or streaming.
     */
    private static boolean verifyKek(byte[] enc, SecretKey kek, boolean stream)
        throws Exception
    {
        DigestCalculatorProvider digProv = new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build();
        if (stream)
        {
            CMSAuthenticatedDataParser ad = new CMSAuthenticatedDataParser(enc, digProv);
            RecipientInformation recipient = (RecipientInformation)ad.getRecipientInfos().getRecipients().iterator().next();
            CMSTypedStream content = recipient.getContentStream(new JceKEKAuthenticatedRecipient(kek).setProvider(SealTestUtil.BC));
            Streams.drain(content.getContentStream());
            byte[] mac = ad.getMac();
            return Arrays.equals(mac, recipient.getMac());
        }

        CMSAuthenticatedData ad = new CMSAuthenticatedData(enc, digProv);
        RecipientInformation recipient = (RecipientInformation)ad.getRecipientInfos().getRecipients().iterator().next();
        recipient.getContent(new JceKEKAuthenticatedRecipient(kek).setProvider(SealTestUtil.BC));
        return Arrays.equals(ad.getMac(), recipient.getMac());
    }

    private static AlgorithmParameters randomIVParameters(ASN1ObjectIdentifier macAlg)
        throws Exception
    {
        byte[] iv = new byte[8];
        new SecureRandom().nextBytes(iv);
        iv[0] |= 0x01;

        AlgorithmParameters params = AlgorithmParameters.getInstance(macAlg.getId(), SealTestUtil.BC);
        if (CMSAlgorithm.RC2_CBC.equals(macAlg))
        {
            params.init(new RC2ParameterSpec(128, iv));
        }
        else
        {
            params.init(new IvParameterSpec(iv));
        }
        return params;
    }

    private static byte[] getCBCMacIV(AlgorithmIdentifier macAlg)
    {
        if (CMSAlgorithm.RC2_CBC.equals(macAlg.getAlgorithm()))
        {
            return RC2CBCParameter.getInstance(macAlg.getParameters()).getIV();
        }
        return ASN1OctetString.getInstance(macAlg.getParameters()).getOctets();
    }

    /*
     * XOR the same difference into the CBC-MAC IV and the first content block, leaving the mac octets alone;
     * optionally add a digestAlgorithm, without authenticated attributes.
     */
    private static byte[] forgeFirstBlock(byte[] enc, byte[] newFirstBlock, boolean addDigestAlgorithm)
        throws Exception
    {
        AuthenticatedData ad = AuthenticatedData.getInstance(ContentInfo.getInstance(enc).getContent());
        byte[] content = ASN1OctetString.getInstance(ad.getEncapsulatedContentInfo().getContent()).getOctets();

        byte[] delta = new byte[8];
        for (int i = 0; i != 8; i++)
        {
            delta[i] = (byte)(content[i] ^ newFirstBlock[i]);
            content[i] ^= delta[i];
        }

        AlgorithmIdentifier macAlg = ad.getMacAlgorithm();
        byte[] iv = getCBCMacIV(macAlg);
        for (int i = 0; i != 8; i++)
        {
            iv[i] ^= delta[i];
        }

        ASN1Encodable params;
        if (CMSAlgorithm.RC2_CBC.equals(macAlg.getAlgorithm()))
        {
            RC2CBCParameter rc2 = RC2CBCParameter.getInstance(macAlg.getParameters());
            params = rc2.getRC2ParameterVersion() == null ? new RC2CBCParameter(iv) : new RC2CBCParameter(rc2.getRC2ParameterVersion().intValue(), iv);
        }
        else
        {
            params = new DEROctetString(iv);
        }

        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(ad.getVersion());
        v.add(ad.getRecipientInfos());
        v.add(new AlgorithmIdentifier(macAlg.getAlgorithm(), params));
        if (addDigestAlgorithm)
        {
            v.add(new DERTaggedObject(false, 1, new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)));
        }
        v.add(new ContentInfo(ad.getEncapsulatedContentInfo().getContentType(), new DEROctetString(content)));
        v.add(ad.getMac());

        return new ContentInfo(CMSObjectIdentifiers.authenticatedData, new DERSequence(v)).getEncoded();
    }

    private static byte[] relabel(byte[] enc, ASN1ObjectIdentifier contentType)
        throws Exception
    {
        AuthenticatedData ad = AuthenticatedData.getInstance(ContentInfo.getInstance(enc).getContent());
        AuthenticatedData relabelled = new AuthenticatedData(ad.getOriginatorInfo(), ad.getRecipientInfos(), ad.getMacAlgorithm(),
            ad.getDigestAlgorithm(), new ContentInfo(contentType, ad.getEncapsulatedContentInfo().getContent()),
            ad.getAuthAttrs(), ad.getMac(), ad.getUnauthAttrs());

        return new ContentInfo(CMSObjectIdentifiers.authenticatedData, relabelled).getEncoded();
    }
}
