package org.bouncycastle.openssl.test;

import java.io.OutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.util.Date;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.CompositePublicKey;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.ContentVerifier;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * CVE-2026-5588 follow-up: the legacy id_alg_composite ContentVerifier accepted a composite signature
 * truncated to a single verifiable component. A composite signature MUST carry every component.
 */
public class SealCompositeKeyTest
{
    private static final String BC = SealTestUtil.BC;

    private static KeyPair ecKp;
    private static KeyPair rsaKp;
    private static CompositePublicKey compPub;
    private static X509CertificateHolder certHldr;

    @BeforeClass
    public static void setUp()
        throws Exception
    {
        SealTestUtil.installProvider();
        ecKp = SealTestUtil.ecSignKeyPair();
        rsaKp = SealTestUtil.rsaSignKeyPair();

        // component 0 = ECDSA, component 1 = RSA
        compPub = new CompositePublicKey(ecKp.getPublic(), rsaKp.getPublic());
        ContentSigner sigGen = SealTestUtil.compositeSigner(ecKp.getPrivate(), rsaKp.getPrivate());

        X500Name name = new X500Name("CN=Composite Strip Test");
        certHldr = new JcaX509v3CertificateBuilder(
            name, BigInteger.valueOf(1),
            new Date(System.currentTimeMillis() - 50000), new Date(System.currentTimeMillis() + 50000),
            name, compPub).build(sigGen);
    }

    private static ContentVerifierProvider verifierProvider()
        throws Exception
    {
        return new JcaContentVerifierProviderBuilder().setProvider(BC).build(compPub);
    }

    private static boolean verifyRaw(byte[] signature)
        throws Exception
    {
        AlgorithmIdentifier sigAlgId = certHldr.getSignatureAlgorithm();
        byte[] tbs = certHldr.toASN1Structure().getTBSCertificate().getEncoded(ASN1Encoding.DER);

        ContentVerifier cv = verifierProvider().get(sigAlgId);
        OutputStream sOut = cv.getOutputStream();
        sOut.write(tbs);
        sOut.close();

        return cv.verify(signature);
    }

    private static X509CertificateHolder withSignature(byte[] signature)
    {
        Certificate cert = certHldr.toASN1Structure();

        return new X509CertificateHolder(Certificate.getInstance(new DERSequence(new ASN1Encodable[]{
            cert.getTBSCertificate(), cert.getSignatureAlgorithm(), new DERBitString(signature)})));
    }

    /**
     * Port of CompositeKeyTest.testCompositeSignatureStripping. The reference signs with
     * JcaContentSignerBuilder("Composite", CompositeAlgorithmSpec), which this distribution does not
     * provide, so the test-local legacy composite signer is used.
     */
    @Test
    public void testCompositeSignatureStripping()
        throws Exception
    {
        // the genuine 2-of-2 composite signature verifies
        Assert.assertTrue("genuine composite signature should verify",
            certHldr.isSignatureValid(verifierProvider()));

        ASN1Sequence sigSeq = ASN1Sequence.getInstance(certHldr.getSignature());
        Assert.assertTrue("expected a two-component composite signature", sigSeq.size() == 2);

        // strip the RSA component, leaving only the (genuine) ECDSA component
        byte[] strippedSig = new DERSequence(sigSeq.getObjectAt(0)).getEncoded(ASN1Encoding.DER);

        Assert.assertFalse("composite signature stripped of a component must not verify", verifyRaw(strippedSig));
    }

    @Test
    public void testStrippedCompositeCertificateRejected()
        throws Exception
    {
        ASN1Sequence sigSeq = ASN1Sequence.getInstance(certHldr.getSignature());
        byte[] strippedSig = new DERSequence(sigSeq.getObjectAt(0)).getEncoded(ASN1Encoding.DER);

        Assert.assertFalse("certificate with a stripped composite signature must not verify",
            withSignature(strippedSig).isSignatureValid(verifierProvider()));
    }

    @Test
    public void testEmptyCompositeSignatureRejected()
        throws Exception
    {
        byte[] emptySig = new DERSequence().getEncoded(ASN1Encoding.DER);

        Assert.assertFalse("empty composite signature must not verify", verifyRaw(emptySig));
        Assert.assertFalse("certificate with an empty composite signature must not verify",
            withSignature(emptySig).isSignatureValid(verifierProvider()));
    }

    @Test
    public void testExtraCompositeComponentRejected()
        throws Exception
    {
        ASN1Sequence sigSeq = ASN1Sequence.getInstance(certHldr.getSignature());

        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(sigSeq.getObjectAt(0));
        v.add(sigSeq.getObjectAt(1));
        v.add(sigSeq.getObjectAt(1));

        Assert.assertFalse("composite signature with an extra component must not verify",
            verifyRaw(new DERSequence(v).getEncoded(ASN1Encoding.DER)));
    }

    @Test
    public void testBadCompositeComponentRejected()
        throws Exception
    {
        ASN1Sequence sigSeq = ASN1Sequence.getInstance(certHldr.getSignature());

        byte[] rsaSig = DERBitString.getInstance(sigSeq.getObjectAt(1)).getOctets();
        rsaSig[rsaSig.length / 2] ^= 0x01;

        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(sigSeq.getObjectAt(0));
        v.add(new DERBitString(rsaSig));

        Assert.assertFalse("composite signature with a corrupted component must not verify",
            verifyRaw(new DERSequence(v).getEncoded(ASN1Encoding.DER)));
    }
}
