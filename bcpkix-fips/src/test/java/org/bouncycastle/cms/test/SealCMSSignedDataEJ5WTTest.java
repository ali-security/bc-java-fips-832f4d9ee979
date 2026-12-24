package org.bouncycastle.cms.test;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Iterator;
import java.util.Set;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DLSet;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.CMSSignedDataParser;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSignerInfoVerifierBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.test.SealGrowth;
import org.bouncycastle.test.SealTestUtil;
import org.bouncycastle.util.Arrays;
import org.junit.Assert;
import org.junit.Test;

/**
 * SEAL-2026-EJ5WT, the CMS half: CMSSignedData and CMSSignedDataParser kept the digest algorithm identifiers of a
 * SignedData in a HashSet, so identifiers that hash alike (here an OCTET STRING parameter holding OIDs that share a
 * hash code) made building the set quadratic. The sets are now built in linear time, the content is digested once per
 * algorithm however many signers use it, and "org.bouncycastle.cms.max_digest_algorithms" bounds the algorithms.
 * <p>
 * Ported from the sealed bcpkix-jdk18on 1.78+sp2p2 NewSignedDataTest (JUnit 3) as JUnit 4 for the BCFIPS provider,
 * with a growth-ratio check in place of its 3 s wall-clock bound.
 */
public class SealCMSSignedDataEJ5WTTest
{
    private static final String CMS_MAX_DIGEST_ALGORITHMS = "org.bouncycastle.cms.max_digest_algorithms";

    private static byte[] collidingDigestAlgorithmsMessage(int log2n)
        throws Exception
    {
        ASN1ObjectIdentifier[] oids = SealGrowth.collidingOIDs(log2n);
        int n = oids.length;
        ASN1EncodableVector algs = new ASN1EncodableVector(n);
        for (int i = 0; i != n; i++)
        {
            // the OID contents hash alike, so as OCTET STRING parameters they make the identifiers hash alike
            byte[] enc = oids[i].getEncoded();
            algs.add(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, new DEROctetString(Arrays.copyOfRange(enc, 2, enc.length))));
        }
        for (int i = 1; i != n; i++)
        {
            Assert.assertEquals(algs.get(0).hashCode(), algs.get(i).hashCode());
        }
        SignedData sd = new SignedData(new DLSet(algs), new ContentInfo(CMSObjectIdentifiers.data, new DEROctetString(new byte[]{ 'h', 'i' })), null, null, new DERSet());
        return new ContentInfo(CMSObjectIdentifiers.signedData, sd).getEncoded();
    }

    private static SealGrowth.Timed digestAlgorithmSetsOf(final byte[] msg)
    {
        return new SealGrowth.Timed()
        {
            public void run()
                throws Exception
            {
                CMSSignedDataParser parser = new CMSSignedDataParser(
                    new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build(), msg);
                parser.getSignedContent().drain();
                parser.getDigestAlgorithmIDs();
                new CMSSignedData(msg).getDigestAlgorithmIDs();
            }
        };
    }

    @Test
    public void testCollidingDigestAlgorithmsAreAllKept()
        throws Exception
    {
        SealTestUtil.installProvider();
        byte[] msg = collidingDigestAlgorithmsMessage(10);
        int n = 1 << 10;

        CMSSignedDataParser parser = new CMSSignedDataParser(
            new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build(), msg);
        parser.getSignedContent().drain();
        Set<AlgorithmIdentifier> parsed = parser.getDigestAlgorithmIDs();
        Set<AlgorithmIdentifier> loaded = new CMSSignedData(msg).getDigestAlgorithmIDs();

        Assert.assertEquals(n, parsed.size());
        Assert.assertEquals(n, loaded.size());
        Assert.assertFalse(loaded.contains(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)));
    }

    @Test
    public void testCollidingDigestAlgorithmsStayLinear()
        throws Exception
    {
        SealTestUtil.installProvider();

        SealGrowth.assertLinearGrowth("digest algorithm sets", digestAlgorithmSetsOf(collidingDigestAlgorithmsMessage(11)),
            digestAlgorithmSetsOf(collidingDigestAlgorithmsMessage(14)));
    }

    private static DigestCalculatorProvider countingProvider(final DigestCalculatorProvider base, final int[] count)
    {
        return new DigestCalculatorProvider()
        {
            public DigestCalculator get(AlgorithmIdentifier digestAlgorithmIdentifier)
                throws OperatorCreationException
            {
                count[0]++;
                return base.get(digestAlgorithmIdentifier);
            }
        };
    }

    private static X509Certificate signCert;
    private static KeyPair signKp;

    private static synchronized void init()
        throws Exception
    {
        if (signCert == null)
        {
            SealTestUtil.installProvider();
            KeyPair caKp = SealTestUtil.rsaCaSignKeyPair();
            SealTestUtil.makeSelfSignedCa("CN=EJ5WT CA", caKp);
            signKp = SealTestUtil.rsaSignKeyPair();
            signCert = SealTestUtil.makeEeCert("CN=EJ5WT CA", caKp, "CN=EJ5WT Signer", signKp.getPublic(), KeyUsage.digitalSignature);
        }
    }

    private static byte[] multiSignerMessage(String[] signatureAlgorithms)
        throws Exception
    {
        init();
        CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build();

        for (int i = 0; i != signatureAlgorithms.length; i++)
        {
            ContentSigner contentSigner = new JcaContentSignerBuilder(signatureAlgorithms[i]).setProvider(SealTestUtil.BC).build(signKp.getPrivate());

            gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(digCalcProv).build(contentSigner, signCert));
        }

        return gen.generate(new CMSProcessableByteArray("Hello World!".getBytes()), true).getEncoded();
    }

    @Test
    public void testSignersShareContentDigest()
        throws Exception
    {
        CMSSignedData s = new CMSSignedData(multiSignerMessage(new String[]{ "SHA256withRSA", "SHA256withRSA", "SHA256withRSA" }));

        int[] count = new int[1];
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build();
        SignerInformationVerifier verifier = new JcaSignerInfoVerifierBuilder(countingProvider(digCalcProv, count)).setProvider(SealTestUtil.BC).build(signCert);
        count[0] = 0;

        Collection signers = s.getSignerInfos().getSigners();
        Assert.assertEquals(3, signers.size());
        for (Iterator it = signers.iterator(); it.hasNext();)
        {
            Assert.assertTrue(((SignerInformation)it.next()).verify(verifier));
        }

        // the content is digested once for the algorithm, not once per signer
        Assert.assertEquals(1, count[0]);
    }

    @Test
    public void testDigestAlgorithmLimit()
        throws Exception
    {
        byte[] encoded = multiSignerMessage(new String[]{ "SHA256withRSA", "SHA384withRSA" });
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider(SealTestUtil.BC).build();
        SignerInformationVerifier verifier = new JcaSignerInfoVerifierBuilder(digCalcProv).setProvider(SealTestUtil.BC).build(signCert);

        System.setProperty(CMS_MAX_DIGEST_ALGORITHMS, "1");
        try
        {
            Iterator it = new CMSSignedData(encoded).getSignerInfos().getSigners().iterator();

            Assert.assertTrue(((SignerInformation)it.next()).verify(verifier));
            try
            {
                ((SignerInformation)it.next()).verify(verifier);
                Assert.fail("second digest algorithm accepted under a limit of one");
            }
            catch (CMSException e)
            {
                Assert.assertEquals("number of digest algorithms exceeds the limit of 1", e.getMessage());
            }

            try
            {
                new CMSSignedDataParser(digCalcProv, encoded);
                Assert.fail("parser accepted two digest algorithms under a limit of one");
            }
            catch (CMSException e)
            {
                Assert.assertEquals("number of digest algorithms exceeds the limit of 1", e.getMessage());
            }
        }
        finally
        {
            System.getProperties().remove(CMS_MAX_DIGEST_ALGORITHMS);
        }

        // unlimited by default
        Collection signers = new CMSSignedData(encoded).getSignerInfos().getSigners();
        Assert.assertEquals(2, signers.size());
        for (Iterator it = signers.iterator(); it.hasNext();)
        {
            Assert.assertTrue(((SignerInformation)it.next()).verify(verifier));
        }
        new CMSSignedDataParser(digCalcProv, encoded).getSignedContent().drain();
    }
}
