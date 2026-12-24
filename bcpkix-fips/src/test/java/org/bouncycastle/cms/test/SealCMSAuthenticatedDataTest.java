package org.bouncycastle.cms.test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.Hashtable;
import java.util.Map;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DLSequence;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.AuthenticatedData;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.KeyUsage;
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
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceCMSMacCalculatorBuilder;
import org.bouncycastle.cms.jcajce.JceKeyTransAuthenticatedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.bouncycastle.util.io.Streams;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

public class SealCMSAuthenticatedDataTest
{
    private static final String BC = SealTestUtil.BC;

    private static KeyPair caKp;
    private static KeyPair _reciKP;
    private static X509Certificate _reciCert;

    @BeforeClass
    public static void setUp()
        throws Exception
    {
        SealTestUtil.installProvider();
        caKp = SealTestUtil.rsaCaSignKeyPair();
        _reciKP = SealTestUtil.rsaEncKeyPair();
        _reciCert = SealTestUtil.makeEeCert("CN=Seal AuthData CA", caKp, "CN=Seal AuthData Recipient",
            _reciKP.getPublic(), KeyUsage.keyEncipherment);
    }

    private static CMSAuthenticatedData generateWithAuthAttrs(byte[] data, DigestCalculatorProvider calcProvider,
                                                              CMSAttributeTableGenerator authGen)
        throws Exception
    {
        CMSAuthenticatedDataGenerator adGen = new CMSAuthenticatedDataGenerator();
        adGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(_reciCert).setProvider(BC));
        if (authGen != null)
        {
            adGen.setAuthenticatedAttributeGenerator(authGen);
        }

        // generate with authenticated attributes (the messageDigest attribute path)
        return adGen.generate(
            new CMSProcessableByteArray(data),
            new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(BC).build(),
            calcProvider.get(new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1)));
    }

    private static RecipientInformation firstRecipient(CMSAuthenticatedData ad)
    {
        return (RecipientInformation)ad.getRecipientInfos().getRecipients().iterator().next();
    }

    @Test
    public void testTamperedContentIsRejected()
        throws Exception
    {
        byte[] data = "Eric H. Echidna".getBytes();

        DigestCalculatorProvider calcProvider = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();

        CMSAuthenticatedData ad = generateWithAuthAttrs(data, calcProvider, null);

        // AuthenticatedData authenticates but does not encrypt the content, so the plaintext is
        // present in the encoding. Flip one content byte to simulate an in-transit substitution,
        // leaving authAttrs and the MAC untouched.
        byte[] encoded = ad.getEncoded();
        int idx = indexOf(encoded, data);
        Assert.assertTrue("content not located in encoding", idx >= 0);
        encoded[idx] ^= 0x01;

        CMSAuthenticatedData tampered = new CMSAuthenticatedData(encoded, calcProvider);
        RecipientInformation recipient = firstRecipient(tampered);

        // read the (tampered) content so the content digest is computed
        recipient.getContent(new JceKeyTransAuthenticatedRecipient(_reciKP.getPrivate()).setProvider(BC));

        try
        {
            recipient.getMac();
            Assert.fail("tampered AuthenticatedData content must not yield a valid MAC");
        }
        catch (CMSRuntimeException e)
        {
            // expected: the recovered content digest no longer matches the messageDigest attribute
            Assert.assertEquals("content digest does not match messageDigest authenticated attribute", e.getMessage());
        }
    }

    @Test
    public void testTamperedContentIsRejectedStreaming()
        throws Exception
    {
        byte[] data = "Eric H. Echidna".getBytes();

        DigestCalculatorProvider calcProvider = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();

        CMSAuthenticatedDataStreamGenerator adGen = new CMSAuthenticatedDataStreamGenerator();
        adGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(_reciCert).setProvider(BC));

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        OutputStream out = adGen.open(bOut,
            new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(BC).build(),
            calcProvider.get(new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1)));
        out.write(data);
        out.close();

        byte[] encoded = bOut.toByteArray();
        int idx = indexOf(encoded, data);
        Assert.assertTrue("content not located in encoding", idx >= 0);
        encoded[idx] ^= 0x01;

        CMSAuthenticatedDataParser ep = new CMSAuthenticatedDataParser(encoded, calcProvider);
        RecipientInformation recipient = (RecipientInformation)ep.getRecipientInfos().getRecipients().iterator().next();

        CMSTypedStream recData = recipient.getContentStream(
            new JceKeyTransAuthenticatedRecipient(_reciKP.getPrivate()).setProvider(BC));
        Streams.readAll(recData.getContentStream());

        // the MAC in the (untouched) message is still the genuine one
        byte[] messageMac = ep.getMac();
        Assert.assertNotNull(messageMac);

        try
        {
            recipient.getMac();
            Assert.fail("tampered AuthenticatedData content must not yield a valid MAC");
        }
        catch (CMSRuntimeException e)
        {
            // expected: the recovered content digest no longer matches the messageDigest attribute
            Assert.assertEquals("content digest does not match messageDigest authenticated attribute", e.getMessage());
        }
        ep.close();
    }

    @Test
    public void testMissingMessageDigestAttributeIsRejected()
        throws Exception
    {
        byte[] data = "Eric H. Echidna".getBytes();

        DigestCalculatorProvider calcProvider = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();

        // authenticated attributes without the messageDigest attribute leave the content unbound to the MAC
        CMSAuthenticatedData ad = generateWithAuthAttrs(data, calcProvider, new CMSAttributeTableGenerator()
        {
            public AttributeTable getAttributes(Map parameters)
            {
                Hashtable std = new Hashtable();
                ASN1ObjectIdentifier contentType = (ASN1ObjectIdentifier)parameters.get(CMSAttributeTableGenerator.CONTENT_TYPE);
                std.put(CMSAttributes.contentType, new Attribute(CMSAttributes.contentType, new DERSet(contentType)));
                return new AttributeTable(std);
            }
        });

        CMSAuthenticatedData parsed = new CMSAuthenticatedData(ad.getEncoded(), calcProvider);
        Assert.assertNull(parsed.getAuthAttrs().get(CMSAttributes.messageDigest));

        RecipientInformation recipient = firstRecipient(parsed);
        recipient.getContent(new JceKeyTransAuthenticatedRecipient(_reciKP.getPrivate()).setProvider(BC));

        try
        {
            recipient.getMac();
            Assert.fail("AuthenticatedData without a messageDigest attribute must not yield a valid MAC");
        }
        catch (CMSRuntimeException e)
        {
            Assert.assertEquals("AuthenticatedData missing or malformed messageDigest authenticated attribute", e.getMessage());
        }
    }

    @Test
    public void testUntamperedContentWithAuthAttrsVerifies()
        throws Exception
    {
        byte[] data = SealTestUtil.message(2049);

        DigestCalculatorProvider calcProvider = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();

        CMSAuthenticatedData ad = new CMSAuthenticatedData(
            generateWithAuthAttrs(data, calcProvider, null).getEncoded(), calcProvider);
        RecipientInformation recipient = firstRecipient(ad);

        byte[] recData = recipient.getContent(new JceKeyTransAuthenticatedRecipient(_reciKP.getPrivate()).setProvider(BC));
        Assert.assertArrayEquals(data, recData);

        Assert.assertArrayEquals(ad.getMac(), recipient.getMac());

        // getContentDigest() must remain correct (and stable) after getMac() has consumed it
        byte[] digest = recipient.getContentDigest();
        Assert.assertNotNull(digest);
        Assert.assertArrayEquals(ad.getContentDigest(), digest);
        Assert.assertArrayEquals(ad.getContentDigest(), recipient.getContentDigest());
    }

    @Test
    public void testUntamperedContentDigestReadBeforeMac()
        throws Exception
    {
        byte[] data = "Eric H. Echidna".getBytes();

        DigestCalculatorProvider calcProvider = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();

        CMSAuthenticatedData ad = new CMSAuthenticatedData(
            generateWithAuthAttrs(data, calcProvider, null).getEncoded(), calcProvider);
        RecipientInformation recipient = firstRecipient(ad);

        Assert.assertArrayEquals(data,
            recipient.getContent(new JceKeyTransAuthenticatedRecipient(_reciKP.getPrivate()).setProvider(BC)));

        // the documented verification pattern: compare the content digest, then the MAC
        Assert.assertArrayEquals(ad.getContentDigest(), recipient.getContentDigest());
        Assert.assertArrayEquals(ad.getMac(), recipient.getMac());
        Assert.assertArrayEquals(ad.getContentDigest(), recipient.getContentDigest());
    }

    @Test
    public void testUntamperedContentWithAuthAttrsVerifiesStreaming()
        throws Exception
    {
        byte[] data = SealTestUtil.message(2049);

        DigestCalculatorProvider calcProvider = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();

        CMSAuthenticatedDataStreamGenerator adGen = new CMSAuthenticatedDataStreamGenerator();
        adGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(_reciCert).setProvider(BC));

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        OutputStream out = adGen.open(bOut,
            new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(BC).build(),
            calcProvider.get(new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1)));
        out.write(data);
        out.close();

        CMSAuthenticatedDataParser ep = new CMSAuthenticatedDataParser(bOut.toByteArray(), calcProvider);
        RecipientInformation recipient = (RecipientInformation)ep.getRecipientInfos().getRecipients().iterator().next();

        CMSTypedStream recData = recipient.getContentStream(
            new JceKeyTransAuthenticatedRecipient(_reciKP.getPrivate()).setProvider(BC));
        Assert.assertArrayEquals(data, Streams.readAll(recData.getContentStream()));

        Assert.assertArrayEquals(ep.getMac(), recipient.getMac());
        Assert.assertNotNull(recipient.getContentDigest());
        ep.close();
    }

    @Test
    public void testNoAuthAttrsUnaffected()
        throws Exception
    {
        byte[] data = "Eric H. Echidna".getBytes();

        CMSAuthenticatedDataGenerator adGen = new CMSAuthenticatedDataGenerator();
        adGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(_reciCert).setProvider(BC));

        CMSAuthenticatedData ad = adGen.generate(
            new CMSProcessableByteArray(data),
            new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(BC).build());

        CMSAuthenticatedData parsed = new CMSAuthenticatedData(ad.getEncoded());
        Assert.assertNull(parsed.getAuthAttrs());

        RecipientInformation recipient = firstRecipient(parsed);
        Assert.assertArrayEquals(data,
            recipient.getContent(new JceKeyTransAuthenticatedRecipient(_reciKP.getPrivate()).setProvider(BC)));
        Assert.assertArrayEquals(parsed.getMac(), recipient.getMac());
        Assert.assertNull(recipient.getContentDigest());
    }

    // In digestAlgorithm-absent mode the MAC covers only the content, so authAttrs carried
    // in the message play no part in it - a message with digestAlgorithm absent but authAttrs
    // present would otherwise let getAuthAttrs() return attacker-inserted attributes with no
    // authentication behind them at all, from a message whose (genuinely valid) content MAC
    // makes it look fully verified. The streaming AuthenticatedDataParser has no way to notice
    // this itself (authAttrs comes later in the SEQUENCE than the digestAlgorithm choice that
    // already committed the parser to a secureReadable strategy), so CMSAuthenticatedDataParser
    // must cross-check the two once authAttrs is actually read.
    @Test
    public void testDigestAbsentAuthAttrsPresentRejected()
        throws Exception
    {
        byte[] data = "Eric H. Echidna".getBytes();

        CMSAuthenticatedDataStreamGenerator adGen = new CMSAuthenticatedDataStreamGenerator();
        ByteArrayOutputStream bOut = new ByteArrayOutputStream();

        adGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(_reciCert).setProvider(BC));

        OutputStream aOut = adGen.open(bOut, new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(BC).build());
        aOut.write(data);
        aOut.close();

        // A genuine digestAlgorithm-absent message: no digestAlgorithm, no authAttrs, a MAC
        // computed over the content alone.
        ContentInfo original = ContentInfo.getInstance(ASN1Primitive.fromByteArray(bOut.toByteArray()));
        AuthenticatedData authData = AuthenticatedData.getInstance(original.getContent());

        // Forge in an attacker-chosen authAttrs set, leaving digestAlgorithm absent and the
        // (content-only) MAC untouched - the MAC never covered content-type either way.
        ASN1Set forgedAuthAttrs = new DERSet(
            new Attribute(CMSAttributes.contentType, new DERSet(CMSObjectIdentifiers.data)));

        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(authData.getVersion());
        v.add(authData.getRecipientInfos());
        v.add(authData.getMacAlgorithm());
        v.add(authData.getEncapsulatedContentInfo());
        v.add(new DERTaggedObject(false, 2, forgedAuthAttrs));
        v.add(authData.getMac());

        ContentInfo forged = new ContentInfo(CMSObjectIdentifiers.authenticatedData, new DLSequence(v));

        // The in-memory CMS wrapper rejects the pairing as a CMSException.
        try
        {
            new CMSAuthenticatedData(forged.getEncoded());
            Assert.fail("CMSAuthenticatedData must reject authAttrs without digestAlgorithm");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Malformed content.", e.getMessage());
            Assert.assertEquals("digestAlgorithm and authAttrs must be set together", e.getCause().getMessage());
        }

        try
        {
            new CMSAuthenticatedData(forged.getEncoded(), new JcaDigestCalculatorProviderBuilder().setProvider(BC).build());
            Assert.fail("CMSAuthenticatedData must reject authAttrs without digestAlgorithm");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Malformed content.", e.getMessage());
            Assert.assertEquals("digestAlgorithm and authAttrs must be set together", e.getCause().getMessage());
        }

        // The streaming parser cannot see the two fields together at construction time, so it
        // cross-checks when authAttrs is finally read. Follow the path a victim application
        // takes: recover the content through the recipient (the content MAC is genuine and
        // verifies), then read the attributes the message claims are authenticated.
        CMSAuthenticatedDataParser ad = new CMSAuthenticatedDataParser(forged.getEncoded());

        RecipientInformation recipient = (RecipientInformation)ad.getRecipientInfos().getRecipients().iterator().next();

        byte[] recData = recipient.getContent(new JceKeyTransAuthenticatedRecipient(_reciKP.getPrivate()).setProvider(BC));

        Assert.assertArrayEquals(data, recData);

        try
        {
            ad.getAuthAttrs();
            Assert.fail("forged authAttrs must be rejected when digestAlgorithm is absent");
        }
        catch (IOException e)
        {
            Assert.assertEquals("authAttrs presence inconsistent with digestAlgorithm presence", e.getMessage());
        }

        // getMac() reads the attributes on the way past, so the MAC comparison a verifier
        // performs cannot succeed on the forged message either.
        try
        {
            ad.getMac();
            Assert.fail("getMac() must not return a MAC for a message with orphan authAttrs");
        }
        catch (IOException e)
        {
            Assert.assertEquals("authAttrs presence inconsistent with digestAlgorithm presence", e.getMessage());
        }

        Assert.assertNull("forged authAttrs must not surface as a content digest", ad.getContentDigest());
        ad.close();
    }

    // The mirror of the above: digestAlgorithm present commits the parser to MACing DER(authAttrs),
    // so a message that then omits authAttrs entirely must not be treated as verifiable either.
    @Test
    public void testDigestPresentAuthAttrsAbsentRejected()
        throws Exception
    {
        byte[] data = "Eric H. Echidna".getBytes();

        CMSAuthenticatedDataStreamGenerator adGen = new CMSAuthenticatedDataStreamGenerator();
        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        DigestCalculatorProvider calcProvider = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();

        adGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(_reciCert).setProvider(BC));

        OutputStream aOut = adGen.open(bOut, new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(BC).build(),
            calcProvider.get(new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1)));
        aOut.write(data);
        aOut.close();

        ContentInfo original = ContentInfo.getInstance(ASN1Primitive.fromByteArray(bOut.toByteArray()));
        AuthenticatedData authData = AuthenticatedData.getInstance(original.getContent());

        // Strip authAttrs, leave digestAlgorithm in place.
        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(authData.getVersion());
        v.add(authData.getRecipientInfos());
        v.add(authData.getMacAlgorithm());
        v.add(new DERTaggedObject(false, 1, authData.getDigestAlgorithm()));
        v.add(authData.getEncapsulatedContentInfo());
        v.add(authData.getMac());

        ContentInfo forged = new ContentInfo(CMSObjectIdentifiers.authenticatedData, new DLSequence(v));

        // The in-memory CMS wrapper rejects the pairing as a CMSException.
        try
        {
            new CMSAuthenticatedData(forged.getEncoded(), calcProvider);
            Assert.fail("CMSAuthenticatedData must reject digestAlgorithm without authAttrs");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Malformed content.", e.getMessage());
            Assert.assertEquals("digestAlgorithm and authAttrs must be set together", e.getCause().getMessage());
        }

        try
        {
            new CMSAuthenticatedData(forged.getEncoded());
            Assert.fail("CMSAuthenticatedData must reject digestAlgorithm without authAttrs");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Malformed content.", e.getMessage());
            Assert.assertEquals("digestAlgorithm and authAttrs must be set together", e.getCause().getMessage());
        }

        CMSAuthenticatedDataParser ad = new CMSAuthenticatedDataParser(forged.getEncoded(), calcProvider);

        RecipientInformation recipient = (RecipientInformation)ad.getRecipientInfos().getRecipients().iterator().next();

        recipient.getContent(new JceKeyTransAuthenticatedRecipient(_reciKP.getPrivate()).setProvider(BC));

        try
        {
            ad.getAuthAttrs();
            Assert.fail("missing authAttrs must be rejected when digestAlgorithm is present");
        }
        catch (IOException e)
        {
            Assert.assertEquals("authAttrs presence inconsistent with digestAlgorithm presence", e.getMessage());
        }
        ad.close();
    }

    private static int indexOf(byte[] haystack, byte[] needle)
    {
        for (int i = 0; i <= haystack.length - needle.length; i++)
        {
            int j = 0;
            while (j < needle.length && haystack[i + j] == needle[j])
            {
                j++;
            }
            if (j == needle.length)
            {
                return i;
            }
        }
        return -1;
    }
}
