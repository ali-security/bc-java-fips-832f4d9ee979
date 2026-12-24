package org.bouncycastle.cms.test;

import java.io.IOException;
import java.math.BigInteger;
import java.security.KeyPair;
import java.util.Date;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.EncryptedContentInfo;
import org.bouncycastle.asn1.cms.EnvelopedData;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.cms.KeyTransRecipientInfo;
import org.bouncycastle.asn1.cms.RecipientIdentifier;
import org.bouncycastle.asn1.cms.RecipientInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerIdentifier;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.KeyTransRecipientId;
import org.bouncycastle.cms.RecipientInformationStore;
import org.bouncycastle.cms.SignerId;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationStore;
import org.bouncycastle.test.SealTestUtil;
import org.bouncycastle.util.Store;
import org.junit.Assert;
import org.junit.Test;

/**
 * CVE-2026-103611 / SEAL-2026-NDKDB: RecipientInformationStore and SignerInformationStore kept their entries in a
 * HashMap keyed on the recipient or signer id, whose hash is built from the issuer name and serial number the
 * sender chose. Ids that collide (one name encoded two ways, or serial numbers sharing a BigInteger hash code) all
 * land in one bucket whose entries are compared with the quadratic X500Name.equals, so parsing and looking up in a
 * message was quadratic in the sender's input. The stores now scan their entries, and name comparison goes through
 * X500NameUtils.areEqual (n log n).
 * <p>
 * Ported from the sealed bcpkix-jdk18on 1.78+sp2p2 NewEnvelopedDataTest / NewSignedDataTest additions. The checks
 * compare how the time grows (eight times the input should cost about eight times as much, where the quadratic
 * form costs about sixty-four times as much) rather than a wall-clock bound.
 */
public class SealCMSStoresLinearTest
{
    private interface Timed
    {
        void run()
            throws Exception;
    }

    /**
     * A name of n single-valued CN RDNs with distinct short values. The reordered form lists the same RDNs in
     * reverse and as UTF8String rather than PrintableString, so it is equal to the plain form but encodes
     * differently - the shape a sender uses to force a full comparison.
     */
    private static X500Name makeLargeName(int n, boolean reordered)
    {
        ASN1EncodableVector rdns = new ASN1EncodableVector();
        for (int k = 0; k < n; k++)
        {
            String s = Integer.toString(reordered ? n - 1 - k : k, 36);
            ASN1Encodable v = reordered ? (ASN1Encodable)new DERUTF8String(s) : new DERPrintableString(s);
            rdns.add(new DERSet(new DERSequence(new ASN1Encodable[]{ BCStyle.CN, v })));
        }
        return X500Name.getInstance(new DERSequence(rdns));
    }

    /** The i-th of a family of serial numbers that all share one BigInteger.hashCode(). */
    private static BigInteger collidingSerial(int i)
    {
        return BigInteger.valueOf(((long)i << 32) | ((12345 - 31 * i) & 0xffffffffL));
    }

    private static long timeOf(Timed timed)
        throws Exception
    {
        long start = System.nanoTime();
        long elapsed;
        int count = 0;
        do
        {
            timed.run();
            count++;
            elapsed = System.nanoTime() - start;
        }
        while (elapsed < 20000000L);
        return elapsed / count;
    }

    /**
     * The large case, eight times the input of the small one, must take less than 24 times as long. The two are
     * timed alternately and the fastest of the rounds kept; a noisy comparison is repeated before it is reported,
     * as quadratic work grows about sixty-four times and so fails every attempt.
     */
    private static void assertLinearGrowth(String what, Timed small, Timed large)
        throws Exception
    {
        long smallTime = 0;
        long largeTime = 0;
        for (int attempt = 0; attempt != 3; attempt++)
        {
            smallTime = Long.MAX_VALUE;
            largeTime = Long.MAX_VALUE;
            for (int round = 0; round != 3; round++)
            {
                smallTime = Math.min(smallTime, timeOf(small));
                largeTime = Math.min(largeTime, timeOf(large));
            }
            if (largeTime < 24 * smallTime)
            {
                return;
            }
        }
        Assert.assertTrue(what + " time grew by " + (largeTime / Math.max(smallTime, 1L)) + "x for 8x the input ("
            + smallTime / 1000000 + "ms, " + largeTime / 1000000 + "ms)", largeTime < 24 * smallTime);
    }

    private static RecipientInfo unverifiedKeyTransRecipient(X500Name issuer, BigInteger serial)
    {
        return new RecipientInfo(new KeyTransRecipientInfo(new RecipientIdentifier(new IssuerAndSerialNumber(issuer, serial)),
            new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE), new DEROctetString(new byte[0])));
    }

    private static byte[] unverifiedEnvelopedData(ASN1EncodableVector recipientInfos)
        throws IOException
    {
        EncryptedContentInfo eci = new EncryptedContentInfo(CMSObjectIdentifiers.data,
            new AlgorithmIdentifier(NISTObjectIdentifiers.id_aes128_CBC, new DEROctetString(new byte[16])), new DEROctetString(new byte[16]));
        return new ContentInfo(CMSObjectIdentifiers.envelopedData, new EnvelopedData(null, new DERSet(recipientInfos), eci, (ASN1Set)null))
            .getEncoded(ASN1Encoding.DER);
    }

    private static byte[] reorderedRecipientsMessage(X500Name plain, int n)
        throws IOException
    {
        ASN1EncodableVector ris = new ASN1EncodableVector();
        ris.add(unverifiedKeyTransRecipient(plain, BigInteger.ONE));
        ris.add(unverifiedKeyTransRecipient(makeLargeName(n, true), BigInteger.ONE));
        return unverifiedEnvelopedData(ris);
    }

    private static byte[] collidingRecipientsMessage(X500Name issuer, int k)
        throws IOException
    {
        ASN1EncodableVector ris = new ASN1EncodableVector();
        for (int i = 1; i <= k; i++)
        {
            ris.add(unverifiedKeyTransRecipient(issuer, collidingSerial(i)));
        }
        return unverifiedEnvelopedData(ris);
    }

    // the recipient store is built by the constructor, before any key is looked for
    private static Timed recipientStoreOf(final byte[] msg)
    {
        return new Timed()
        {
            public void run()
                throws Exception
            {
                new CMSEnvelopedData(msg).getRecipientInfos();
            }
        };
    }

    @Test
    public void testReorderedRecipientIssuersStayLinear()
        throws Exception
    {
        int n = 800;
        X500Name plain = makeLargeName(n, false);
        X500Name largePlain = makeLargeName(8 * n, false);
        byte[] small = reorderedRecipientsMessage(plain, n);
        byte[] large = reorderedRecipientsMessage(largePlain, 8 * n);

        RecipientInformationStore recipients = new CMSEnvelopedData(large).getRecipientInfos();
        Assert.assertEquals(2, recipients.size());
        Assert.assertEquals(2, recipients.getRecipients(new KeyTransRecipientId(largePlain, BigInteger.ONE)).size());

        // two recipients whose issuers are the same name differently encoded: equal ids, one hash bucket
        assertLinearGrowth("CMSEnvelopedData", recipientStoreOf(small), recipientStoreOf(large));
    }

    @Test
    public void testCollidingRecipientIdsStayLinear()
        throws Exception
    {
        int k = 500;
        X500Name issuer = new X500Name("CN=x");
        byte[] small = collidingRecipientsMessage(issuer, k);
        byte[] large = collidingRecipientsMessage(issuer, 8 * k);

        RecipientInformationStore recipients = new CMSEnvelopedData(large).getRecipientInfos();
        Assert.assertEquals(8 * k, recipients.size());
        Assert.assertEquals(1, recipients.getRecipients(new KeyTransRecipientId(issuer, collidingSerial(8 * k))).size());
        Assert.assertEquals(0, recipients.getRecipients(new KeyTransRecipientId(issuer, BigInteger.ONE)).size());

        assertLinearGrowth("CMSEnvelopedData", recipientStoreOf(small), recipientStoreOf(large));
    }

    private static SignerInfo unverifiedSignerInfo(X500Name issuer, BigInteger serial)
    {
        // the signature value is junk: the stores are built before anything is verified
        return new SignerInfo(new SignerIdentifier(new IssuerAndSerialNumber(issuer, serial)),
            new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256), (ASN1Set)null,
            new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption), new DEROctetString(new byte[64]), (ASN1Set)null);
    }

    private static byte[] unverifiedSignedData(ASN1Set certs, ASN1Set signerInfos)
        throws IOException
    {
        SignedData sd = new SignedData(new DERSet(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)),
            new ContentInfo(CMSObjectIdentifiers.data, new DEROctetString(new byte[]{ 'h', 'i' })), certs, null, signerInfos);
        return new ContentInfo(CMSObjectIdentifiers.signedData, sd).getEncoded(ASN1Encoding.DER);
    }

    private static byte[] reorderedSignersMessage(X500Name plain, int n)
        throws IOException
    {
        // two signers whose issuers are the same name differently encoded: equal ids, one hash bucket
        return unverifiedSignedData(null, new DERSet(new ASN1Encodable[]{
            unverifiedSignerInfo(plain, BigInteger.ONE),
            unverifiedSignerInfo(makeLargeName(n, true), BigInteger.ONE) }));
    }

    private static byte[] collidingSignersMessage(X500Name issuer, int k)
        throws IOException
    {
        ASN1EncodableVector sis = new ASN1EncodableVector();
        for (int i = 1; i <= k; i++)
        {
            sis.add(unverifiedSignerInfo(issuer, collidingSerial(i)));
        }
        return unverifiedSignedData(null, new DERSet(sis));
    }

    // the signer store is built, and kept, by getSignerInfos: each run parses the message afresh
    private static Timed signerStoreOf(final byte[] msg)
    {
        return new Timed()
        {
            public void run()
                throws Exception
            {
                new CMSSignedData(msg).getSignerInfos();
            }
        };
    }

    private static X509CertificateHolder issuedBy(X500Name issuer)
        throws Exception
    {
        SealTestUtil.installProvider();
        KeyPair kp = SealTestUtil.rsaSignKeyPair();
        return new JcaX509v3CertificateBuilder(issuer, BigInteger.ONE,
            new Date(System.currentTimeMillis() - 1000L), new Date(System.currentTimeMillis() + 86400000L),
            new X500Name("CN=x"), kp.getPublic())
            .build(SealTestUtil.signer(kp.getPrivate()));
    }

    // the documented lookup: one signer and one certificate whose issuer is the reordered form
    private static Timed certificateLookupOf(X500Name plain, int n)
        throws Exception
    {
        byte[] msg = unverifiedSignedData(new DERSet(issuedBy(makeLargeName(n, true)).toASN1Structure()),
            new DERSet(unverifiedSignerInfo(plain, BigInteger.ONE)));
        final CMSSignedData parsed = new CMSSignedData(msg);
        final SignerInformation signer = (SignerInformation)parsed.getSignerInfos().getSigners().iterator().next();
        final Store certs = parsed.getCertificates();

        Assert.assertEquals(1, certs.getMatches(signer.getSID()).size());

        return new Timed()
        {
            public void run()
                throws Exception
            {
                certs.getMatches(signer.getSID());
            }
        };
    }

    @Test
    public void testReorderedSignerIssuersAndCertificateLookupStayLinear()
        throws Exception
    {
        int n = 800;
        X500Name plain = makeLargeName(n, false);
        X500Name largePlain = makeLargeName(8 * n, false);

        SignerInformationStore signers = new CMSSignedData(reorderedSignersMessage(largePlain, 8 * n)).getSignerInfos();
        Assert.assertEquals(2, signers.size());
        Assert.assertEquals(2, signers.getSigners(new SignerId(largePlain, BigInteger.ONE)).size());

        assertLinearGrowth("getSignerInfos",
            signerStoreOf(reorderedSignersMessage(plain, n)), signerStoreOf(reorderedSignersMessage(largePlain, 8 * n)));

        assertLinearGrowth("getMatches", certificateLookupOf(plain, n), certificateLookupOf(largePlain, 8 * n));
    }

    @Test
    public void testCollidingSignerIdsStayLinear()
        throws Exception
    {
        int k = 500;
        X500Name issuer = new X500Name("CN=x");
        byte[] large = collidingSignersMessage(issuer, 8 * k);

        SignerInformationStore signers = new CMSSignedData(large).getSignerInfos();
        Assert.assertEquals(8 * k, signers.size());
        Assert.assertEquals(1, signers.getSigners(new SignerId(issuer, collidingSerial(8 * k))).size());
        Assert.assertEquals(0, signers.getSigners(new SignerId(issuer, BigInteger.ONE)).size());

        assertLinearGrowth("getSignerInfos", signerStoreOf(collidingSignersMessage(issuer, k)), signerStoreOf(large));
    }

    private static X500Name nameOf(String[] values)
    {
        ASN1EncodableVector rdns = new ASN1EncodableVector();
        for (int k = 0; k < values.length; k++)
        {
            rdns.add(new DERSet(new DERSequence(new ASN1Encodable[]{ BCStyle.CN, new DERPrintableString(values[k]) })));
        }
        return X500Name.getInstance(new DERSequence(rdns));
    }

    private static boolean sameSigner(X500Name issuer1, X500Name issuer2)
    {
        return new SignerId(issuer1, BigInteger.ONE).equals(new SignerId(issuer2, BigInteger.ONE));
    }

    private static X500Name alteredLargeName(int n)
    {
        ASN1EncodableVector rdns = new ASN1EncodableVector();
        for (int k = 0; k < n; k++)
        {
            String s = Integer.toString(k == n / 2 ? n : n - 1 - k, 36);
            rdns.add(new DERSet(new DERSequence(new ASN1Encodable[]{ BCStyle.CN, new DERUTF8String(s) })));
        }
        return X500Name.getInstance(new DERSequence(rdns));
    }

    private static Timed signerIdComparisonOf(final X500Name plain, final X500Name reordered, final X500Name altered)
    {
        return new Timed()
        {
            public void run()
                throws Exception
            {
                sameSigner(plain, reordered);
                sameSigner(reordered, plain);
                sameSigner(plain, altered);
                sameSigner(altered, plain);
            }
        };
    }

    @Test
    public void testSignerIdIssuerComparison()
        throws Exception
    {
        // equality is on the multiset of RDNs: a repeated RDN has to be repeated on both sides
        Assert.assertTrue(sameSigner(nameOf(new String[]{ "a", "a", "b" }), nameOf(new String[]{ "b", "a", "a" })));
        Assert.assertTrue(sameSigner(nameOf(new String[]{ "a", "b", "a" }), nameOf(new String[]{ "a", "a", "b" })));
        Assert.assertFalse(sameSigner(nameOf(new String[]{ "a", "a", "b" }), nameOf(new String[]{ "a", "b", "b" })));
        Assert.assertFalse(sameSigner(nameOf(new String[]{ "a", "b", "c" }), nameOf(new String[]{ "a", "b", "d" })));
        Assert.assertFalse(sameSigner(nameOf(new String[]{ "a", "b" }), nameOf(new String[]{ "a", "b", "c" })));
        // the comparison is case and space insensitive in either order
        Assert.assertTrue(sameSigner(nameOf(new String[]{ "A", "b c" }), nameOf(new String[]{ "b  C", "a" })));
        Assert.assertFalse(sameSigner(nameOf(new String[]{ "ab", "c" }), nameOf(new String[]{ "c", "a b" })));
        Assert.assertTrue(sameSigner(new X500Name("CN=Test, O=Bouncy Castle, C=AU"), new X500Name("C=AU, O=Bouncy Castle, CN=Test")));
        Assert.assertFalse(new SignerId(nameOf(new String[]{ "a" }), BigInteger.ONE).equals(new SignerId(nameOf(new String[]{ "a" }), BigInteger.TEN)));
        Assert.assertFalse(new SignerId(nameOf(new String[]{ "a" }), BigInteger.ONE).equals(new SignerId(null, BigInteger.ONE)));
        Assert.assertTrue(new SignerId(null, BigInteger.ONE).equals(new SignerId(null, BigInteger.ONE)));

        // the same large name reordered and differently encoded, and one value changed in the middle
        int n = 800;
        X500Name plain = makeLargeName(n, false);
        X500Name reordered = makeLargeName(n, true);
        X500Name altered = alteredLargeName(n);
        X500Name largePlain = makeLargeName(8 * n, false);
        X500Name largeReordered = makeLargeName(8 * n, true);
        X500Name largeAltered = alteredLargeName(8 * n);

        Assert.assertTrue("reordered large issuers not equal", sameSigner(largePlain, largeReordered) && sameSigner(largeReordered, largePlain));
        Assert.assertFalse("altered large issuer equal", sameSigner(largePlain, largeAltered) || sameSigner(largeAltered, largePlain));
        Assert.assertEquals(new SignerId(largePlain, BigInteger.ONE).hashCode(), new SignerId(largeReordered, BigInteger.ONE).hashCode());

        assertLinearGrowth("SignerId.equals", signerIdComparisonOf(plain, reordered, altered),
            signerIdComparisonOf(largePlain, largeReordered, largeAltered));
    }
}
