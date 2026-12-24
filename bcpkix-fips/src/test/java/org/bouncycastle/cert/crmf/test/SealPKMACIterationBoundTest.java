package org.bouncycastle.cert.crmf.test;

import java.math.BigInteger;
import java.security.KeyPair;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.cmp.CMPObjectIdentifiers;
import org.bouncycastle.asn1.cmp.PBMParameter;
import org.bouncycastle.asn1.crmf.CertReqMsg;
import org.bouncycastle.asn1.crmf.PKMACValue;
import org.bouncycastle.asn1.crmf.POPOSigningKey;
import org.bouncycastle.asn1.crmf.POPOSigningKeyInput;
import org.bouncycastle.asn1.crmf.ProofOfPossession;
import org.bouncycastle.asn1.iana.IANAObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.crmf.CRMFException;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.bouncycastle.cert.crmf.PKMACBuilder;
import org.bouncycastle.cert.crmf.PKMACValuesCalculator;
import org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessageBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator;
import org.bouncycastle.operator.MacCalculator;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * The iteration count of an RFC 4211 PKMAC / CMP password-based MAC travels in the unauthenticated
 * PBMParameter of an incoming CMP message, so PKMACBuilder must bound it (positive, fits an int, and
 * below a default ceiling when no explicit maxIterations was given) before the iterated hash runs.
 */
public class SealPKMACIterationBoundTest
{
    private static final String PKMAC_MAX_ITERATION_COUNT = "org.bouncycastle.pkmac.max_iteration_count";

    private static final AlgorithmIdentifier OWF = new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1);
    private static final AlgorithmIdentifier MAC = new AlgorithmIdentifier(IANAObjectIdentifiers.hmacSHA1, DERNull.INSTANCE);
    private static final byte[] SALT = new byte[20];

    @BeforeClass
    public static void setUp()
    {
        SealTestUtil.installProvider();
    }

    private static PKMACBuilder builder()
    {
        return new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(SealTestUtil.BC));
    }

    @Test
    public void testPKMACIterationCountCeiling()
        throws Exception
    {
        // A PKMACBuilder with no explicit ceiling must still reject an attacker-declared iteration
        // count (from an untrusted CMP PBMParameter) before the iterated hash runs.
        PBMParameter hostile = new PBMParameter(SALT, OWF, Integer.MAX_VALUE, MAC);
        try
        {
            builder().setParameters(hostile);
            Assert.fail("no exception on oversized iteration count");
        }
        catch (IllegalArgumentException e)
        {
            Assert.assertTrue(e.getMessage(), e.getMessage().startsWith("iteration count exceeds limit"));
        }

        // A legitimate count is still accepted.
        PBMParameter benign = new PBMParameter(SALT, OWF, 1000, MAC);
        builder().setParameters(benign);
    }

    @Test
    public void testHostileCountRejectedOnVerifyPath()
        throws Exception
    {
        // the path a CMP responder takes when verifying password-based MAC protection
        PBMParameter hostile = new PBMParameter(SALT, OWF, Integer.MAX_VALUE, MAC);
        try
        {
            builder().get(new AlgorithmIdentifier(CMPObjectIdentifiers.passwordBasedMac, hostile), "secret".toCharArray());
            Assert.fail("no exception from get() on oversized iteration count");
        }
        catch (IllegalArgumentException e)
        {
            Assert.assertTrue(e.getMessage(), e.getMessage().startsWith("iteration count exceeds limit"));
        }

        // a legitimate count still yields a working calculator
        PBMParameter benign = new PBMParameter(SALT, OWF, 1000, MAC);
        MacCalculator calc = builder().get(new AlgorithmIdentifier(CMPObjectIdentifiers.passwordBasedMac, benign), "secret".toCharArray());
        calc.getOutputStream().write(new byte[]{1, 2, 3});
        Assert.assertEquals(20, calc.getMac().length);
    }

    @Test
    public void testOutOfRangeCountsRejected()
        throws Exception
    {
        // A count that is not positive, or does not fit an int, must be refused too: the iterated hash's
        // do-while runs about 2^31 times for Integer.MIN_VALUE, which is not above any ceiling.
        ASN1Integer[] badCounts = new ASN1Integer[]{
            new ASN1Integer(Integer.MIN_VALUE),
            new ASN1Integer(-1),
            new ASN1Integer(0),
            new ASN1Integer(BigInteger.valueOf(1).shiftLeft(40)) };
        for (int i = 0; i != badCounts.length; i++)
        {
            PBMParameter bad = new PBMParameter(new DEROctetString(SALT), OWF, badCounts[i], MAC);
            try
            {
                builder().setParameters(bad);
                Assert.fail("no exception on iteration count " + badCounts[i].getValue());
            }
            catch (IllegalArgumentException e)
            {
                Assert.assertEquals("iteration count out of range", e.getMessage());
            }

            try
            {
                builder().get(new AlgorithmIdentifier(CMPObjectIdentifiers.passwordBasedMac, bad), "secret".toCharArray());
                Assert.fail("no exception from get() on iteration count " + badCounts[i].getValue());
            }
            catch (IllegalArgumentException e)
            {
                Assert.assertEquals("iteration count out of range", e.getMessage());
            }
        }
    }

    @Test
    public void testExplicitCeilingTakesPrecedence()
        throws Exception
    {
        PBMParameter params = new PBMParameter(SALT, OWF, 5000, MAC);
        try
        {
            new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(SealTestUtil.BC), 1000).setParameters(params);
            Assert.fail("no exception on count above explicit ceiling");
        }
        catch (IllegalArgumentException e)
        {
            Assert.assertEquals("iteration count exceeds limit (5000 > 1000)", e.getMessage());
        }
    }

    @Test
    public void testDefaultCeilingConfigurable()
        throws Exception
    {
        PBMParameter params = new PBMParameter(SALT, OWF, 5000, MAC);
        String old = System.getProperty(PKMAC_MAX_ITERATION_COUNT);
        System.setProperty(PKMAC_MAX_ITERATION_COUNT, "2000");
        try
        {
            builder().setParameters(params);
            Assert.fail("no exception on count above configured default ceiling");
        }
        catch (IllegalArgumentException e)
        {
            Assert.assertEquals("iteration count exceeds limit (5000 > 2000)", e.getMessage());
        }
        finally
        {
            if (old == null)
            {
                System.clearProperty(PKMAC_MAX_ITERATION_COUNT);
            }
            else
            {
                System.setProperty(PKMAC_MAX_ITERATION_COUNT, old);
            }
        }
    }

    /**
     * Port of AllTests.testPKMACProofOfPossessionIterationCountCeiling. The reference generates a
     * 512-bit RSA key and signs with SHA1withRSA, which BC FIPS does not allow, so the cached 2048-bit
     * signing key pair and SHA256withRSA stand in for them.
     */
    @Test
    public void testPKMACProofOfPossessionIterationCountCeiling()
        throws Exception
    {
        KeyPair kp = SealTestUtil.rsaSignKeyPair();

        JcaCertificateRequestMessageBuilder certReqBuild = new JcaCertificateRequestMessageBuilder(BigInteger.ONE);

        certReqBuild.setPublicKey(kp.getPublic())
                    .setAuthInfoPKMAC(builder(), "fred".toCharArray())
                    .setProofOfPossessionSigningKeySigner(SealTestUtil.signer(kp.getPrivate()));

        CertReqMsg legit = certReqBuild.build().toASN1Structure();
        POPOSigningKey popoSign = POPOSigningKey.getInstance(legit.getPop().getObject());

        // Swap in a publicKeyMAC declaring an attacker-chosen iteration count. The PKMAC is checked
        // before the POP signature, so the PBMParameter alone reaches the iterated hash.
        PBMParameter hostile = new PBMParameter(new byte[20], OWF, Integer.MAX_VALUE, MAC);
        POPOSigningKeyInput hostileInput = new POPOSigningKeyInput(
            new PKMACValue(hostile, new DERBitString(new byte[20])), popoSign.getPoposkInput().getPublicKey());
        CertReqMsg forged = new CertReqMsg(legit.getCertReq(),
            new ProofOfPossession(new POPOSigningKey(hostileInput, popoSign.getAlgorithmIdentifier(), popoSign.getSignature())), null);

        CertificateRequestMessage certReqMsg = new CertificateRequestMessage(forged.getEncoded());
        CountingPKMACValuesCalculator calculator = new CountingPKMACValuesCalculator(100000);

        try
        {
            certReqMsg.isValidSigningKeyPOP(new JcaContentVerifierProviderBuilder().setProvider(SealTestUtil.BC).build(kp.getPublic()),
                new PKMACBuilder(calculator), "fred".toCharArray());
            Assert.fail("no exception on oversized PKMAC iteration count");
        }
        catch (IllegalArgumentException e)
        {
            Assert.assertTrue(e.getMessage(), e.getMessage().startsWith("iteration count exceeds limit"));
        }

        Assert.assertEquals("iterated hash must not run for an oversized iteration count", 0, calculator.digestCount);
    }

    /**
     * Delegating PKMAC calculator that counts iterated-hash rounds and aborts once a bound is
     * passed, so a missing iteration-count ceiling fails the test rather than hanging it.
     */
    private static class CountingPKMACValuesCalculator
        implements PKMACValuesCalculator
    {
        private final PKMACValuesCalculator delegate = new JcePKMACValuesCalculator().setProvider(SealTestUtil.BC);
        private final int bound;

        int digestCount;

        CountingPKMACValuesCalculator(int bound)
        {
            this.bound = bound;
        }

        public void setup(AlgorithmIdentifier digestAlg, AlgorithmIdentifier macAlg)
            throws CRMFException
        {
            delegate.setup(digestAlg, macAlg);
        }

        public byte[] calculateDigest(byte[] data)
            throws CRMFException
        {
            if (++digestCount > bound)
            {
                throw new AssertionError("iterated hash ran past " + bound + " rounds: iteration count not bounded");
            }

            return delegate.calculateDigest(data);
        }

        public byte[] calculateMac(byte[] pwd, byte[] data)
            throws CRMFException
        {
            return delegate.calculateMac(pwd, data);
        }
    }
}
