package org.bouncycastle.pkix.test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer;
import org.bouncycastle.pkix.util.ErrorBundle;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.Test;

/**
 * Regression tests for CVE-2026-71889: org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer never
 * applied X.509 name constraints to the end-entity certificate.
 * <p>
 * RFC 5280 sec. 6.1.3 (b) and (c) apply the accumulated name constraints to every certificate in
 * the path, the target certificate included - the self-issued exemption in sec. 4.2.1.10 is waived
 * for the final certificate, and sec. 6.1.5 (wrap-up) does not revisit name constraints. The
 * reviewer drove the check from a loop bound of index &gt; 0, which is the bound the CA-only steps
 * want; index 0 is the end-entity certificate under the standard CertPath ordering, so a leaf whose
 * subject or SAN violated its issuing CA's constraints reviewed as valid with no errors at all,
 * while CertPathValidator("PKIX") rejected the identical chain.
 */
public class SealPKIXCertPathReviewerLeafTest
{
    private static final AtomicLong SERIAL = new AtomicLong(System.currentTimeMillis());

    private static final X500Name ROOT_DN = new X500Name("CN=NC Leaf Test Root CA");
    private static final X500Name INT_DN = new X500Name("CN=NC Leaf Test Constrained Intermediate CA");

    // --- reference: testNameConstraintsAppliedToLeaf ---------------------------------------------

    @Test
    public void testNameConstraintsAppliedToLeaf()
        throws Exception
    {
        installBcAlias();

        KeyPair rootKp = SealTestUtil.rsaCaSignKeyPair();
        KeyPair intKp = SealTestUtil.rsaSignKeyPair();

        X509Certificate rootCert = SealTestUtil.makeSelfSignedCa(ROOT_DN.toString(), rootKp);
        X509Certificate intCert = generateConstrainedCA(rootKp, intKp, new NameConstraints(
            new GeneralSubtree[]{ new GeneralSubtree(dnsName("partner-a.example.com")) }, null));

        // a leaf the constrained CA was never authorised to vouch for
        CertPath badPath = generatePath(intKp, intCert, new X500Name("CN=attacker.evil.com"),
            new GeneralNames(dnsName("attacker.evil.com")));

        // ground truth: the trust-deciding validator rejects it
        assertValidatorRejects(rootCert, badPath);

        PKIXCertPathReviewer reviewer = review(rootCert, badPath);
        Assert.assertFalse("pkix reviewer accepted a name-constraint-violating leaf", reviewer.isValidCertPath());
        Assert.assertTrue("pkix reviewer did not report the violation against the leaf, got " + errorIds(reviewer),
            hasError(reviewer, 0, "CertPathReviewer.notPermittedEmail"));

        // compatibility control: a leaf inside the permitted subtree still reviews as valid
        CertPath goodPath = generatePath(intKp, intCert, new X500Name("CN=host.partner-a.example.com"),
            new GeneralNames(dnsName("host.partner-a.example.com")));

        CertPathValidator.getInstance("PKIX", SealTestUtil.BC).validate(goodPath, params(rootCert));

        PKIXCertPathReviewer okReviewer = review(rootCert, goodPath);
        Assert.assertTrue("pkix reviewer rejected a compliant leaf, got " + errorIds(okReviewer),
            okReviewer.isValidCertPath());
    }

    // --- additional vectors for this version -----------------------------------------------------

    /**
     * An excluded subtree imposed by the issuing CA applies to the leaf's subjectAltName too.
     */
    @Test
    public void testExcludedSubtreeAppliedToLeaf()
        throws Exception
    {
        installBcAlias();

        KeyPair rootKp = SealTestUtil.rsaCaSignKeyPair();
        KeyPair intKp = SealTestUtil.rsaSignKeyPair();

        X509Certificate rootCert = SealTestUtil.makeSelfSignedCa(ROOT_DN.toString(), rootKp);
        X509Certificate intCert = generateConstrainedCA(rootKp, intKp, new NameConstraints(
            null, new GeneralSubtree[]{ new GeneralSubtree(dnsName("evil.com")) }));

        CertPath badPath = generatePath(intKp, intCert, new X500Name("CN=Excluded Leaf"),
            new GeneralNames(dnsName("attacker.evil.com")));

        assertValidatorRejects(rootCert, badPath);

        PKIXCertPathReviewer reviewer = review(rootCert, badPath);
        Assert.assertFalse("pkix reviewer accepted a leaf in an excluded subtree", reviewer.isValidCertPath());
        Assert.assertTrue("pkix reviewer did not report the excluded name against the leaf, got " + errorIds(reviewer),
            hasError(reviewer, 0, "CertPathReviewer.notPermittedEmail"));

        CertPath goodPath = generatePath(intKp, intCert, new X500Name("CN=Allowed Leaf"),
            new GeneralNames(dnsName("host.good.example.com")));

        CertPathValidator.getInstance("PKIX", SealTestUtil.BC).validate(goodPath, params(rootCert));

        PKIXCertPathReviewer okReviewer = review(rootCert, goodPath);
        Assert.assertTrue("pkix reviewer rejected a compliant leaf, got " + errorIds(okReviewer),
            okReviewer.isValidCertPath());
    }

    /**
     * Permitted and excluded directoryName subtrees imposed by the issuing CA apply to the leaf's
     * subject DN too.
     */
    @Test
    public void testDirectoryNameConstraintsAppliedToLeaf()
        throws Exception
    {
        installBcAlias();

        KeyPair rootKp = SealTestUtil.rsaCaSignKeyPair();
        KeyPair intKp = SealTestUtil.rsaSignKeyPair();

        X509Certificate rootCert = SealTestUtil.makeSelfSignedCa(ROOT_DN.toString(), rootKp);

        // permitted subtree: the leaf subject must sit below C=US,O=Partner A
        X509Certificate permittedIntCert = generateConstrainedCA(rootKp, intKp, new NameConstraints(
            new GeneralSubtree[]{ new GeneralSubtree(dirName("C=US,O=Partner A")) }, null));

        CertPath notPermittedPath = generatePath(intKp, permittedIntCert, new X500Name("C=US,O=Evil Corp,CN=attacker"),
            null);

        assertValidatorRejects(rootCert, notPermittedPath);

        PKIXCertPathReviewer notPermittedReviewer = review(rootCert, notPermittedPath);
        Assert.assertFalse("pkix reviewer accepted a leaf subject outside the permitted subtree",
            notPermittedReviewer.isValidCertPath());
        Assert.assertTrue("pkix reviewer did not report the subject DN against the leaf, got "
            + errorIds(notPermittedReviewer),
            hasError(notPermittedReviewer, 0, "CertPathReviewer.notPermittedDN"));

        CertPath permittedPath = generatePath(intKp, permittedIntCert, new X500Name("C=US,O=Partner A,CN=host"), null);

        CertPathValidator.getInstance("PKIX", SealTestUtil.BC).validate(permittedPath, params(rootCert));

        PKIXCertPathReviewer permittedReviewer = review(rootCert, permittedPath);
        Assert.assertTrue("pkix reviewer rejected a leaf subject inside the permitted subtree, got "
            + errorIds(permittedReviewer), permittedReviewer.isValidCertPath());

        // excluded subtree: the leaf subject must not sit below C=US,O=Evil Corp
        X509Certificate excludedIntCert = generateConstrainedCA(rootKp, intKp, new NameConstraints(
            null, new GeneralSubtree[]{ new GeneralSubtree(dirName("C=US,O=Evil Corp")) }));

        CertPath excludedPath = generatePath(intKp, excludedIntCert, new X500Name("C=US,O=Evil Corp,CN=attacker"), null);

        assertValidatorRejects(rootCert, excludedPath);

        PKIXCertPathReviewer excludedReviewer = review(rootCert, excludedPath);
        Assert.assertFalse("pkix reviewer accepted a leaf subject in an excluded subtree",
            excludedReviewer.isValidCertPath());
        Assert.assertTrue("pkix reviewer did not report the excluded subject DN against the leaf, got "
            + errorIds(excludedReviewer),
            hasError(excludedReviewer, 0, "CertPathReviewer.excludedDN"));

        CertPath notExcludedPath = generatePath(intKp, excludedIntCert, new X500Name("C=US,O=Partner A,CN=host"), null);

        CertPathValidator.getInstance("PKIX", SealTestUtil.BC).validate(notExcludedPath, params(rootCert));

        PKIXCertPathReviewer notExcludedReviewer = review(rootCert, notExcludedPath);
        Assert.assertTrue("pkix reviewer rejected a leaf subject outside the excluded subtree, got "
            + errorIds(notExcludedReviewer), notExcludedReviewer.isValidCertPath());
    }

    /**
     * The sec. 4.2.1.10 self-issued exemption does not cover the final certificate in the path: a
     * leaf whose subject repeats its issuer's DN is still checked against that issuer's constraints.
     */
    @Test
    public void testSelfIssuedLeafIsChecked()
        throws Exception
    {
        installBcAlias();

        KeyPair rootKp = SealTestUtil.rsaCaSignKeyPair();
        KeyPair intKp = SealTestUtil.rsaSignKeyPair();

        X509Certificate rootCert = SealTestUtil.makeSelfSignedCa(ROOT_DN.toString(), rootKp);
        X509Certificate intCert = generateConstrainedCA(rootKp, intKp, new NameConstraints(
            new GeneralSubtree[]{ new GeneralSubtree(dnsName("partner-a.example.com")) }, null));

        // the leaf's subject is its issuer's DN, so it is self-issued
        CertPath badPath = generatePath(intKp, intCert, INT_DN, new GeneralNames(dnsName("attacker.evil.com")));

        assertValidatorRejects(rootCert, badPath);

        PKIXCertPathReviewer reviewer = review(rootCert, badPath);
        Assert.assertFalse("pkix reviewer accepted a self-issued name-constraint-violating leaf",
            reviewer.isValidCertPath());
        Assert.assertTrue("pkix reviewer did not report the violation against the self-issued leaf, got "
            + errorIds(reviewer),
            hasError(reviewer, 0, "CertPathReviewer.notPermittedEmail"));
    }

    // --- helpers -------------------------------------------------------------------------------

    private static GeneralName dnsName(String name)
    {
        return new GeneralName(GeneralName.dNSName, name);
    }

    private static GeneralName dirName(String name)
    {
        return new GeneralName(new X500Name(name));
    }

    /**
     * The intermediate CA directly below the root, carrying <code>nc</code>. This version's reviewer
     * needs a path length constraint on every CA in the path.
     */
    private static X509Certificate generateConstrainedCA(KeyPair rootKp, KeyPair intKp, NameConstraints nc)
        throws Exception
    {
        return makeCert(ROOT_DN, rootKp, INT_DN, intKp.getPublic(), 0, null, nc);
    }

    /**
     * The path leaf -&gt; constrained intermediate, the leaf issued by the intermediate with the given
     * subject and subject alternative names (may be null).
     */
    private static CertPath generatePath(KeyPair intKp, X509Certificate intCert, X500Name leafDn,
                                         GeneralNames altNames)
        throws Exception
    {
        KeyPair leafKp = SealTestUtil.generateRsa();
        X509Certificate leafCert = makeCert(INT_DN, intKp, leafDn, leafKp.getPublic(), -1, altNames, null);

        CertificateFactory cf = CertificateFactory.getInstance("X.509", SealTestUtil.BC);

        return cf.generateCertPath(Arrays.asList(new Certificate[]{ leafCert, intCert }));
    }

    /**
     * Build a certificate signed by <code>issuerKp</code>. A non-negative <code>pathLen</code> makes
     * it a CA certificate with that path length constraint, a negative one an end-entity certificate.
     */
    private static X509Certificate makeCert(X500Name issuer, KeyPair issuerKp, X500Name subject,
                                            PublicKey subjectKey, int pathLen, GeneralNames altNames, NameConstraints nc)
        throws Exception
    {
        X509v3CertificateBuilder bldr = new JcaX509v3CertificateBuilder(issuer,
            BigInteger.valueOf(SERIAL.incrementAndGet()), SealTestUtil.daysFromNow(-1), SealTestUtil.daysFromNow(30),
            subject, subjectKey);

        JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();

        if (pathLen >= 0)
        {
            bldr.addExtension(Extension.basicConstraints, true, new BasicConstraints(pathLen));
            bldr.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        }
        else
        {
            bldr.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            bldr.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        }
        bldr.addExtension(Extension.subjectKeyIdentifier, false, extUtils.createSubjectKeyIdentifier(subjectKey));
        bldr.addExtension(Extension.authorityKeyIdentifier, false,
            extUtils.createAuthorityKeyIdentifier(issuerKp.getPublic()));
        if (altNames != null)
        {
            bldr.addExtension(Extension.subjectAlternativeName, false, altNames);
        }
        if (nc != null)
        {
            bldr.addExtension(Extension.nameConstraints, true, nc);
        }

        return SealTestUtil.toCert(bldr.build(SealTestUtil.signer(issuerKp.getPrivate())));
    }

    private static PKIXParameters params(X509Certificate rootCert)
        throws Exception
    {
        Set trust = new HashSet();
        trust.add(new TrustAnchor(rootCert, null));

        PKIXParameters param = new PKIXParameters(trust);
        param.setRevocationEnabled(false);

        return param;
    }

    private static void assertValidatorRejects(X509Certificate rootCert, CertPath path)
        throws Exception
    {
        try
        {
            CertPathValidator.getInstance("PKIX", SealTestUtil.BC).validate(path, params(rootCert));
            Assert.fail("CertPathValidator accepted a name-constraint-violating leaf");
        }
        catch (CertPathValidatorException e)
        {
            // expected
        }
    }

    private static PKIXCertPathReviewer review(X509Certificate rootCert, CertPath path)
        throws Exception
    {
        PKIXCertPathReviewer reviewer = new PKIXCertPathReviewer();
        reviewer.init(path, params(rootCert));

        return reviewer;
    }

    private static boolean hasError(PKIXCertPathReviewer certPathReviewer, int index, String id)
    {
        for (Iterator it = certPathReviewer.getErrors(index).iterator(); it.hasNext();)
        {
            ErrorBundle msg = (ErrorBundle)it.next();
            if (id.equals(msg.getId()))
            {
                return true;
            }
        }
        return false;
    }

    private static String errorIds(PKIXCertPathReviewer certPathReviewer)
    {
        StringBuffer sb = new StringBuffer();
        List[] errors = certPathReviewer.getErrors();
        for (int i = 0; i != errors.length; i++)
        {
            for (Iterator it = errors[i].iterator(); it.hasNext();)
            {
                ErrorBundle msg = (ErrorBundle)it.next();
                sb.append('[').append(i - 1).append("] ").append(msg.getId()).append(' ');
            }
        }
        return sb.toString();
    }

    /**
     * PKIXCertPathReviewer.init() rebuilds the path with CertificateFactory.getInstance("X.509", "BC").
     * Only the BCFIPS provider is available here, so register the test-only "BC" alias provider whose
     * X.509 CertificateFactory delegates to the BCFIPS one.
     */
    private static synchronized void installBcAlias()
    {
        SealTestUtil.installProvider();
        if (Security.getProvider("BC") == null)
        {
            Security.addProvider(new SealPKIXNameConstraintBypassTest.BcAliasProvider());
        }
    }
}
