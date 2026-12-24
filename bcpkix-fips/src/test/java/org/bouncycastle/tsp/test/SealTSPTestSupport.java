package org.bouncycastle.tsp.test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenGenerator;

/**
 * Builds time-stamp tokens for the Seal TSP tests: a self-signed TSA certificate carrying the critical
 * timeStamping extended key usage that TimeStampToken.validate requires, a token generator, and a way to
 * re-sign a token's TSTInfo with a chosen signing-time.
 */
class SealTSPTestSupport
{
    static final String BC = SealTestUtil.BC;

    private static KeyPair kp;
    private static X509Certificate cert;

    static synchronized KeyPair keyPair()
        throws Exception
    {
        SealTestUtil.installProvider();
        if (kp == null)
        {
            kp = SealTestUtil.rsaSignKeyPair();
        }
        return kp;
    }

    static synchronized X509Certificate tsaCert()
        throws Exception
    {
        if (cert == null)
        {
            String dn = "CN=Seal Test TSA, O=Seal, C=US";
            JcaX509v3CertificateBuilder bldr = new JcaX509v3CertificateBuilder(new X500Name(dn),
                BigInteger.valueOf(System.nanoTime()), SealTestUtil.daysFromNow(-1), SealTestUtil.daysFromNow(30),
                new X500Name(dn), keyPair().getPublic());
            bldr.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            bldr.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
            cert = SealTestUtil.toCert(bldr.build(SealTestUtil.signer(keyPair().getPrivate())));
        }
        return cert;
    }

    static SignerInformationVerifier verifier()
        throws Exception
    {
        SealTestUtil.installProvider();
        return new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(tsaCert());
    }

    static TimeStampTokenGenerator tokenGenerator()
        throws Exception
    {
        SealTestUtil.installProvider();
        DigestCalculator sha256 = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build()
            .get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        TimeStampTokenGenerator gen = new TimeStampTokenGenerator(
            new JcaSimpleSignerInfoGeneratorBuilder().setProvider(BC).build("SHA256withRSA", keyPair().getPrivate(), tsaCert()),
            sha256, new ASN1ObjectIdentifier("1.2"));

        List certs = new ArrayList();
        certs.add(tsaCert());
        gen.addCertificates(new JcaCertStore(certs));
        gen.setAccuracySeconds(1);

        return gen;
    }

    /**
     * A token whose message imprint uses the given hash algorithm; the response generator is told to accept
     * the imprint algorithm explicitly, so this works whatever the library's defaults are.
     */
    static TimeStampToken token(ASN1ObjectIdentifier imprintAlg, int digestLength, Date genTime)
        throws Exception
    {
        Set accepted = new HashSet();
        accepted.add(imprintAlg);

        TimeStampRequest request = new TimeStampRequestGenerator()
            .generate(imprintAlg, new byte[digestLength], BigInteger.valueOf(100));

        return new TimeStampResponseGenerator(tokenGenerator(), accepted)
            .generate(request, new BigInteger("23"), genTime).getTimeStampToken();
    }

    /**
     * Re-sign the token's TSTInfo with the given signing-time, keeping its other signed attributes, so the
     * result carries a valid TSA signature over the disagreeing time.
     */
    static TimeStampToken withSigningTime(TimeStampToken token, Date signingTime)
        throws Exception
    {
        PrivateKey key = keyPair().getPrivate();

        AttributeTable signedAttrs = token.getSignedAttributes()
            .remove(CMSAttributes.contentType)
            .remove(CMSAttributes.messageDigest)
            .remove(CMSAttributes.cmsAlgorithmProtect)
            .remove(CMSAttributes.signingTime)
            .add(CMSAttributes.signingTime, new Time(signingTime));

        CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
        gen.addSignerInfoGenerator(new JcaSimpleSignerInfoGeneratorBuilder().setProvider(BC)
            .setSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(signedAttrs))
            .build("SHA256withRSA", key, tsaCert()));
        gen.addCertificates(token.getCertificates());

        return new TimeStampToken(gen.generate(
            new CMSProcessableByteArray(PKCSObjectIdentifiers.id_ct_TSTInfo, token.getTimeStampInfo().getEncoded()), true));
    }

    static Date now()
    {
        return new Date((System.currentTimeMillis() / 1000) * 1000);
    }
}
