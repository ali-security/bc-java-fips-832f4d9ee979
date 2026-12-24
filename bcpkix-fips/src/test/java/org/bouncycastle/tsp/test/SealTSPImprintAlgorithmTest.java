package org.bouncycastle.tsp.test;

import java.util.Set;

import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TSPException;
import org.bouncycastle.tsp.TSPValidationException;
import org.bouncycastle.tsp.TimeStampToken;
import org.junit.Assert;
import org.junit.Test;

/**
 * CVE-2026-103606: TSPAlgorithms.ALLOWED included MD5 and TimeStampToken.validate() did not check the
 * message imprint algorithm at all, so a token whose imprint was an MD5 digest validated. validate() now
 * refuses an imprint algorithm outside TSPAlgorithms.ALLOWED (which no longer holds MD5) with failure code
 * badAlg; MD5 is available through TSPAlgorithms.LEGACY, the "org.bouncycastle.tsp.allowed_imprint_algorithms"
 * property, or validate(verifier, Set).
 * <p>
 * Ported from the sealed bcpkix-jdk18on 1.78+sp2p2 NewTSPTest / ParseTest additions.
 */
public class SealTSPImprintAlgorithmTest
{
    private static final String ALLOWED_PROPERTY = "org.bouncycastle.tsp.allowed_imprint_algorithms";

    private static void assertBadAlg(TimeStampToken token, SignerInformationVerifier verifier)
        throws Exception
    {
        try
        {
            token.validate(verifier);
            Assert.fail("MD5 imprint validated");
        }
        catch (TSPValidationException e)
        {
            Assert.assertEquals("message imprint algorithm not allowed.", e.getMessage());
            Assert.assertEquals(PKIFailureInfo.badAlg, e.getFailureCode());
        }
    }

    @Test
    public void testMd5ImprintIsRejectedByDefault()
        throws Exception
    {
        TimeStampToken token = SealTSPTestSupport.token(TSPAlgorithms.MD5, 16, SealTSPTestSupport.now());

        Assert.assertEquals(TSPAlgorithms.MD5, token.getTimeStampInfo().getMessageImprintAlgOID());
        // still a validly signed token: only the imprint algorithm makes it unacceptable
        Assert.assertTrue(token.isSignatureValid(SealTSPTestSupport.verifier()));

        assertBadAlg(token, SealTSPTestSupport.verifier());
    }

    @Test
    public void testStrongImprintsStillValidate()
        throws Exception
    {
        SealTSPTestSupport.token(TSPAlgorithms.SHA256, 32, SealTSPTestSupport.now()).validate(SealTSPTestSupport.verifier());
        SealTSPTestSupport.token(TSPAlgorithms.SHA1, 20, SealTSPTestSupport.now()).validate(SealTSPTestSupport.verifier());
    }

    @Test
    public void testAllowedSetNoLongerHoldsMd5()
    {
        Assert.assertFalse(TSPAlgorithms.ALLOWED.contains(TSPAlgorithms.MD5));
        Assert.assertTrue(TSPAlgorithms.ALLOWED.contains(TSPAlgorithms.SHA256));

        try
        {
            TSPAlgorithms.ALLOWED.add(TSPAlgorithms.MD5);
            Assert.fail("ALLOWED is modifiable");
        }
        catch (UnsupportedOperationException e)
        {
            // expected: a caller must not be able to re-enable MD5 for the whole JVM
        }
    }

    @Test
    public void testPropertyCanAllowMd5()
        throws Exception
    {
        TimeStampToken token = SealTSPTestSupport.token(TSPAlgorithms.MD5, 16, SealTSPTestSupport.now());
        SignerInformationVerifier verifier = SealTSPTestSupport.verifier();

        System.setProperty(ALLOWED_PROPERTY, "SHA-256, MD5");
        try
        {
            token.validate(verifier);
        }
        finally
        {
            System.clearProperty(ALLOWED_PROPERTY);
        }

        assertBadAlg(token, verifier);
    }

    @Test
    public void testPropertyNarrowsTheAllowedSet()
        throws Exception
    {
        TimeStampToken sha1 = SealTSPTestSupport.token(TSPAlgorithms.SHA1, 20, SealTSPTestSupport.now());
        SignerInformationVerifier verifier = SealTSPTestSupport.verifier();

        System.setProperty(ALLOWED_PROPERTY, "SHA-256");
        try
        {
            try
            {
                sha1.validate(verifier);
                Assert.fail("SHA-1 imprint validated though only SHA-256 was allowed");
            }
            catch (TSPValidationException e)
            {
                Assert.assertEquals(PKIFailureInfo.badAlg, e.getFailureCode());
            }
        }
        finally
        {
            System.clearProperty(ALLOWED_PROPERTY);
        }
    }

    @Test
    public void testUnknownDigestInPropertyIsReported()
        throws Exception
    {
        TimeStampToken token = SealTSPTestSupport.token(TSPAlgorithms.SHA256, 32, SealTSPTestSupport.now());

        System.setProperty(ALLOWED_PROPERTY, "NOT-A-DIGEST");
        try
        {
            token.validate(SealTSPTestSupport.verifier());
            Assert.fail("unknown digest name ignored");
        }
        catch (TSPException e)
        {
            Assert.assertTrue(e.getMessage(), e.getMessage().indexOf("NOT-A-DIGEST") >= 0);
        }
        finally
        {
            System.clearProperty(ALLOWED_PROPERTY);
        }
    }

    // post-fix API: validate(SignerInformationVerifier, Set) and TSPAlgorithms.LEGACY
    @Test
    public void testLegacySetAndExplicitSetAcceptMd5()
        throws Exception
    {
        TimeStampToken token = SealTSPTestSupport.token(TSPAlgorithms.MD5, 16, SealTSPTestSupport.now());
        SignerInformationVerifier verifier = SealTSPTestSupport.verifier();

        Assert.assertTrue(TSPAlgorithms.LEGACY.contains(TSPAlgorithms.MD5));

        token.validate(verifier, TSPAlgorithms.LEGACY);

        Set onlySha256 = java.util.Collections.singleton(TSPAlgorithms.SHA256);
        try
        {
            token.validate(verifier, onlySha256);
            Assert.fail("MD5 accepted by a set without it");
        }
        catch (TSPValidationException e)
        {
            Assert.assertEquals(PKIFailureInfo.badAlg, e.getFailureCode());
        }
    }
}
