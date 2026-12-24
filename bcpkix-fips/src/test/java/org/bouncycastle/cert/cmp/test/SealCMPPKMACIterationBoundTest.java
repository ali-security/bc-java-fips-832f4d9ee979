package org.bouncycastle.cert.cmp.test;

import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cmp.CMPObjectIdentifiers;
import org.bouncycastle.asn1.cmp.PBMParameter;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIHeaderBuilder;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.asn1.iana.IANAObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.cert.cmp.CMPException;
import org.bouncycastle.cert.cmp.GeneralPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessage;
import org.bouncycastle.cert.crmf.CRMFException;
import org.bouncycastle.cert.crmf.PKMACBuilder;
import org.bouncycastle.cert.crmf.PKMACValuesCalculator;
import org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * CVE-2026-59647: the iteration count of a CMP passwordBasedMac protection travels in the
 * unauthenticated PBMParameter of the message header, so verifying an incoming message must not let
 * an attacker-chosen count drive the iterated hash.
 */
public class SealCMPPKMACIterationBoundTest
{
    private static final String BC = SealTestUtil.BC;

    @BeforeClass
    public static void setUp()
    {
        SealTestUtil.installProvider();
    }

    /**
     * Port of AllTests.testMacProtectedMessageIterationCountCeiling.
     */
    @Test
    public void testMacProtectedMessageIterationCountCeiling()
        throws Exception
    {
        GeneralName sender = new GeneralName(new X500Name("CN=attacker"));
        GeneralName recip = new GeneralName(new X500Name("CN=victim"));

        // passwordBasedMac protection declaring an attacker-chosen iteration count: the
        // PBMParameter is not itself authenticated, so no password is needed to send it.
        PBMParameter hostile = new PBMParameter(new byte[20], new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1),
            Integer.MAX_VALUE, new AlgorithmIdentifier(IANAObjectIdentifiers.hmacSHA1, DERNull.INSTANCE));

        PKIHeaderBuilder hdr = new PKIHeaderBuilder(2, sender, recip);
        hdr.setProtectionAlg(new AlgorithmIdentifier(CMPObjectIdentifiers.passwordBasedMac, hostile));

        PKIMessage forged = new PKIMessage(hdr.build(), new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE),
            new DERBitString(new byte[20]));
        ProtectedPKIMessage message = new ProtectedPKIMessage(new GeneralPKIMessage(forged.getEncoded()));

        Assert.assertTrue("message should carry password based MAC protection", message.hasPasswordBasedMacProtection());

        CountingPKMACValuesCalculator calculator = new CountingPKMACValuesCalculator(100000);

        try
        {
            message.verify(new PKMACBuilder(calculator), "secret".toCharArray());
            Assert.fail("no exception on oversized PKMAC iteration count");
        }
        catch (CMPException e)
        {
            Throwable cause = e.getCause();
            while (cause != null && !(cause instanceof IllegalArgumentException))
            {
                cause = cause.getCause();
            }
            Assert.assertNotNull("IllegalArgumentException expected in cause chain: " + e, cause);
            Assert.assertTrue(cause.getMessage(), cause.getMessage().startsWith("iteration count exceeds limit"));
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
        private final PKMACValuesCalculator delegate = new JcePKMACValuesCalculator().setProvider(BC);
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
