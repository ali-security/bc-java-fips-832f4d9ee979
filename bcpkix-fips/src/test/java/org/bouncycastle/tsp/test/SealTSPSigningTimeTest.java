package org.bouncycastle.tsp.test;

import java.util.Date;

import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TSPValidationException;
import org.bouncycastle.tsp.TimeStampToken;
import org.junit.Assert;
import org.junit.Test;

/**
 * CVE-2026-103615: a signing-time signed attribute is the TSA's own statement of when it signed, as genTime
 * is. A token in which the two disagreed validated, so a TSA signature could be replayed under another time.
 * A generated token now carries its genTime as signing-time, and validate() rejects a token where the two
 * differ by more than the accuracy plus one minute, unless the
 * "org.bouncycastle.tsp.allow_inconsistent_signing_time" property is set.
 * <p>
 * Ported from the sealed bcpkix-jdk18on 1.78+sp2p2 NewTSPTest#testSigningTimeAgreesWithGenTime.
 */
public class SealTSPSigningTimeTest
{
    private static final String ALLOW_INCONSISTENT = "org.bouncycastle.tsp.allow_inconsistent_signing_time";

    @Test
    public void testGeneratedTokenCarriesGenTimeAsSigningTime()
        throws Exception
    {
        // a genTime well away from the clock: the generator's signing-time must follow it, not the clock
        Date genTime = new Date(SealTSPTestSupport.now().getTime() + 60 * 60 * 1000L);
        TimeStampToken token = SealTSPTestSupport.token(TSPAlgorithms.SHA256, 32, genTime);

        Attribute signingTimeAttr = token.getSignedAttributes().get(CMSAttributes.signingTime);
        Assert.assertNotNull("no signing-time attribute on generated token", signingTimeAttr);
        Assert.assertEquals(genTime, Time.getInstance(signingTimeAttr.getAttrValues().getObjectAt(0)).getDate());
        Assert.assertEquals(genTime, token.getTimeStampInfo().getGenTime());

        token.validate(SealTSPTestSupport.verifier());
    }

    @Test
    public void testSigningTimeWithinAllowanceIsAccepted()
        throws Exception
    {
        Date genTime = SealTSPTestSupport.now();
        TimeStampToken token = SealTSPTestSupport.token(TSPAlgorithms.SHA256, 32, genTime);
        SignerInformationVerifier verifier = SealTSPTestSupport.verifier();

        // accuracy is one second plus a one minute allowance
        SealTSPTestSupport.withSigningTime(token, new Date(genTime.getTime() + 60 * 1000L + 1000L)).validate(verifier);
        SealTSPTestSupport.withSigningTime(token, new Date(genTime.getTime() - 60 * 1000L - 1000L)).validate(verifier);
    }

    @Test
    public void testInconsistentSigningTimeIsRejected()
        throws Exception
    {
        Date genTime = SealTSPTestSupport.now();
        TimeStampToken token = SealTSPTestSupport.token(TSPAlgorithms.SHA256, 32, genTime);
        SignerInformationVerifier verifier = SealTSPTestSupport.verifier();

        Date[] inconsistent = new Date[]{
            new Date(genTime.getTime() + 60 * 1000L + 2000L),
            new Date(genTime.getTime() - 60 * 1000L - 2000L),
            new Date(genTime.getTime() + 24 * 60 * 60 * 1000L) };

        for (int i = 0; i != inconsistent.length; i++)
        {
            // an inconsistent token is still constructed, so a caller can report it rather than lose it
            TimeStampToken bad = SealTSPTestSupport.withSigningTime(token, inconsistent[i]);
            Assert.assertTrue(bad.isSignatureValid(verifier));

            try
            {
                bad.validate(verifier);
                Assert.fail("no exception on inconsistent signing-time " + inconsistent[i]);
            }
            catch (TSPValidationException e)
            {
                Assert.assertEquals("signing-time attribute does not agree with genTime.", e.getMessage());
            }
        }
    }

    @Test
    public void testPropertyAllowsInconsistentSigningTime()
        throws Exception
    {
        Date genTime = SealTSPTestSupport.now();
        TimeStampToken bad = SealTSPTestSupport.withSigningTime(
            SealTSPTestSupport.token(TSPAlgorithms.SHA256, 32, genTime), new Date(genTime.getTime() + 24 * 60 * 60 * 1000L));
        SignerInformationVerifier verifier = SealTSPTestSupport.verifier();

        System.setProperty(ALLOW_INCONSISTENT, "true");
        try
        {
            bad.validate(verifier);
        }
        finally
        {
            System.clearProperty(ALLOW_INCONSISTENT);
        }

        try
        {
            bad.validate(verifier);
            Assert.fail("property leaked");
        }
        catch (TSPValidationException e)
        {
            Assert.assertEquals("signing-time attribute does not agree with genTime.", e.getMessage());
        }
    }
}
