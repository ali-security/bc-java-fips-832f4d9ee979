package org.bouncycastle.cert.cmp.test;

import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Date;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIHeaderBuilder;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.asn1.misc.MiscObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.cmp.GeneralPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessageBuilder;
import org.bouncycastle.jcajce.CompositePublicKey;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * CVE-2026-5588: the legacy id_alg_composite CompositeVerifier accepted a CMP protection whose
 * composite signature SEQUENCE was empty (or carried fewer components than the composite algorithm).
 */
public class SealCMPCompositeProtectionTest
{
    private static final String BC = SealTestUtil.BC;

    private static KeyPair ecKp;
    private static KeyPair rsaKp;

    @BeforeClass
    public static void setUp()
        throws Exception
    {
        SealTestUtil.installProvider();
        ecKp = SealTestUtil.ecSignKeyPair();
        rsaKp = SealTestUtil.rsaSignKeyPair();
    }

    private static AlgorithmIdentifier compositeAlg(AlgorithmIdentifier[] innerAlgs)
    {
        return new AlgorithmIdentifier(MiscObjectIdentifiers.id_alg_composite, new DERSequence(innerAlgs));
    }

    private static ProtectedPKIMessage forge(GeneralName sender, GeneralName recip, PKIBody body,
                                             AlgorithmIdentifier protectionAlg, byte[] protection)
    {
        PKIHeaderBuilder fh = new PKIHeaderBuilder(2, sender, recip);
        fh.setProtectionAlg(protectionAlg);

        PKIMessage forged = new PKIMessage(fh.build(), body, new DERBitString(protection));
        return new ProtectedPKIMessage(new GeneralPKIMessage(forged));
    }

    /**
     * Port of AllTests.testComposite. The reference uses an MLDSA44-RSA2048 composite key and the
     * "COMPOSITE" content signer, neither of which this distribution provides, so an EC + RSA
     * CompositePublicKey with a test-local legacy composite signer stands in for it.
     */
    @Test
    public void testComposite()
        throws Exception
    {
        PublicKey trustedKey = new CompositePublicKey(ecKp.getPublic(), rsaKp.getPublic());

        ContentVerifierProvider verifier =
            new JcaContentVerifierProviderBuilder().setProvider(BC).build(trustedKey);

        GeneralName sender = new GeneralName(new X500Name("CN=attacker"));
        GeneralName recip = new GeneralName(new X500Name("CN=victim"));
        PKIBody body = new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE);

        // NORMAL: legitimately signed with the component private keys
        ContentSigner signer = SealTestUtil.compositeSigner(ecKp.getPrivate(), rsaKp.getPrivate());
        ProtectedPKIMessage legit = new ProtectedPKIMessageBuilder(sender, recip)
            .setMessageTime(new Date())
            .setBody(body)
            .build(signer);

        Assert.assertTrue(legit.verify(verifier));

        // protectionAlg.algorithm  = 1.3.6.1.4.1.18227.2.1 (id_alg_composite)
        // protectionAlg.parameters = SEQUENCE { AlgId(ecdsa-with-SHA256), AlgId(sha256WithRSA, NULL) }
        // protection               = BIT STRING wrapping 30 00 (empty SEQ)
        //   -> sigSeq.size()==0 -> loop body never runs -> verify() returned true
        AlgorithmIdentifier innerAlg1 = new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256);
        AlgorithmIdentifier innerAlg2 = new AlgorithmIdentifier(
            PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);
        AlgorithmIdentifier compositeAlg = compositeAlg(new AlgorithmIdentifier[]{innerAlg1, innerAlg2});

        // Signature bytes: an empty DER SEQUENCE. Two bytes. No key needed.
        ProtectedPKIMessage forgedPM = forge(sender, recip, body, compositeAlg, new DERSequence().getEncoded());

        Assert.assertFalse(forgedPM.verify(verifier));
    }

    /**
     * Port of AllTests.testForgedComposite: a plain (non-composite) trusted RSA key, attacked with a
     * composite protection algorithm and an empty signature sequence.
     */
    @Test
    public void testForgedComposite()
        throws Exception
    {
        PublicKey trustedKey = rsaKp.getPublic();

        ContentVerifierProvider verifier =
            new JcaContentVerifierProviderBuilder().setProvider(BC).build(trustedKey);

        GeneralName sender = new GeneralName(new X500Name("CN=attacker"));
        GeneralName recip = new GeneralName(new X500Name("CN=victim"));
        PKIBody body = new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE);

        // NORMAL: legitimately signed with the private key
        ContentSigner signer = SealTestUtil.signer(rsaKp.getPrivate());
        ProtectedPKIMessage legit = new ProtectedPKIMessageBuilder(sender, recip)
            .setMessageTime(new Date())
            .setBody(body)
            .build(signer);

        Assert.assertTrue(legit.verify(verifier));

        // protectionAlg.algorithm  = 1.3.6.1.4.1.18227.2.1 (id_alg_composite)
        // protectionAlg.parameters = SEQUENCE { AlgId(sha256WithRSA, NULL) }
        //   -> createCompositeVerifier builds sigs[] = { one real Signature }
        //      so the "no matching signature found" guard passes
        // protection               = BIT STRING wrapping 30 00 (empty SEQ)
        //   -> sigSeq.size()==0 -> loop body never runs -> verify() returned true
        AlgorithmIdentifier innerAlg = new AlgorithmIdentifier(
            PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);
        AlgorithmIdentifier compositeAlg = compositeAlg(new AlgorithmIdentifier[]{innerAlg});

        // Signature bytes: an empty DER SEQUENCE. Two bytes. No key needed.
        ProtectedPKIMessage forgedPM = forge(sender, recip, body, compositeAlg, new DERSequence().getEncoded());

        Assert.assertFalse(forgedPM.verify(verifier));
    }

    /**
     * A genuine composite protection truncated to its leading (verifying) component must not verify.
     */
    @Test
    public void testStrippedCompositeProtection()
        throws Exception
    {
        PublicKey trustedKey = new CompositePublicKey(ecKp.getPublic(), rsaKp.getPublic());

        GeneralName sender = new GeneralName(new X500Name("CN=attacker"));
        GeneralName recip = new GeneralName(new X500Name("CN=victim"));
        PKIBody body = new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE);

        ProtectedPKIMessage legit = new ProtectedPKIMessageBuilder(sender, recip)
            .setMessageTime(new Date())
            .setBody(body)
            .build(SealTestUtil.compositeSigner(ecKp.getPrivate(), rsaKp.getPrivate()));

        Assert.assertTrue(legit.verify(new JcaContentVerifierProviderBuilder().setProvider(BC).build(trustedKey)));

        PKIMessage legitMsg = legit.toASN1Structure();
        ASN1Sequence sigSeq = ASN1Sequence.getInstance(legitMsg.getProtection().getOctets());
        Assert.assertEquals(2, sigSeq.size());

        // keep only the genuine ECDSA component, drop the RSA component
        byte[] stripped = new DERSequence(sigSeq.getObjectAt(0)).getEncoded(ASN1Encoding.DER);
        ProtectedPKIMessage strippedPM = new ProtectedPKIMessage(new GeneralPKIMessage(
            new PKIMessage(legitMsg.getHeader(), legitMsg.getBody(), new DERBitString(stripped))));

        Assert.assertFalse(strippedPM.verify(new JcaContentVerifierProviderBuilder().setProvider(BC).build(trustedKey)));

        // an extra trailing component must not verify either
        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(sigSeq.getObjectAt(0));
        v.add(sigSeq.getObjectAt(1));
        v.add(sigSeq.getObjectAt(1));
        byte[] extended = new DERSequence(v).getEncoded(ASN1Encoding.DER);
        ProtectedPKIMessage extendedPM = new ProtectedPKIMessage(new GeneralPKIMessage(
            new PKIMessage(legitMsg.getHeader(), legitMsg.getBody(), new DERBitString(extended))));

        Assert.assertFalse(extendedPM.verify(new JcaContentVerifierProviderBuilder().setProvider(BC).build(trustedKey)));
    }

    /**
     * A plain trusted RSA key, attacked with a composite protection algorithm listing an algorithm the
     * key cannot check followed by RSA, and a signature sequence carrying only a dummy first component.
     */
    @Test
    public void testForgedCompositeUnmatchedComponentOnly()
        throws Exception
    {
        ContentVerifierProvider verifier =
            new JcaContentVerifierProviderBuilder().setProvider(BC).build(rsaKp.getPublic());

        GeneralName sender = new GeneralName(new X500Name("CN=attacker"));
        GeneralName recip = new GeneralName(new X500Name("CN=victim"));
        PKIBody body = new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE);

        AlgorithmIdentifier compositeAlg = compositeAlg(new AlgorithmIdentifier[]{
            new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256),
            new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE)});

        // one component only, positioned where the key has no matching verifier
        byte[] protection = new DERSequence(new ASN1Encodable[]{new DERBitString(new byte[16])})
            .getEncoded(ASN1Encoding.DER);

        ProtectedPKIMessage forgedPM = forge(sender, recip, body, compositeAlg, protection);

        Assert.assertFalse(forgedPM.verify(verifier));
    }
}
