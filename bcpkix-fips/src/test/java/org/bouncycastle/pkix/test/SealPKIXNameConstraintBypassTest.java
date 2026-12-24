package org.bouncycastle.pkix.test;

import java.io.InputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CRL;
import java.security.cert.CRLException;
import java.security.cert.CertPath;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateFactorySpi;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collection;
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
import org.bouncycastle.pkix.PKIXNameConstraintValidator;
import org.bouncycastle.pkix.PKIXNameConstraintValidatorException;
import org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer;
import org.bouncycastle.pkix.util.ErrorBundle;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.Test;

/**
 * Regression tests for CVE-2026-8763: X.509 name-constraint bypasses in the PKIX name-constraint
 * validator (org.bouncycastle.pkix.PKIXNameConstraintValidator, used by
 * org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer), by which a compromised or mis-issuing
 * name-constrained intermediate CA could escape its constraints:
 * <ul>
 * <li>rfc822Name, uniformResourceIdentifier (and, in this version, dNSName) host comparisons did not
 * canonicalise the RFC 1034 root-label trailing dot, so "ceo@bank.com." /
 * "https://competitor.example./" / "bank.com." escaped an excluded subtree;</li>
 * <li>a tested host carrying an empty label (a doubled dot, a leading dot, a second trailing dot) was
 * not refused, so it could escape an excluded subtree.</li>
 * </ul>
 */
public class SealPKIXNameConstraintBypassTest
{
    private static final AtomicLong SERIAL = new AtomicLong(System.currentTimeMillis());

    // --- helpers -------------------------------------------------------------------------------

    private static GeneralName dnsName(String name)
    {
        return new GeneralName(GeneralName.dNSName, name);
    }

    private static GeneralName emailName(String name)
    {
        return new GeneralName(GeneralName.rfc822Name, name);
    }

    private static GeneralName uriName(String name)
    {
        return new GeneralName(GeneralName.uniformResourceIdentifier, name);
    }

    /**
     * Return true if <code>name</code> is refused by a validator carrying <code>constraint</code> as
     * its only excluded subtree.
     */
    private static boolean isExcluded(GeneralName constraint, GeneralName name)
    {
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        validator.addExcludedSubtree(new GeneralSubtree(constraint));

        try
        {
            validator.checkExcluded(name);
            return false;
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            return true;
        }
    }

    /**
     * Return true if <code>name</code> is accepted by a validator carrying <code>constraint</code> as
     * its only permitted subtree.
     */
    private static boolean isPermitted(GeneralName constraint, GeneralName name)
    {
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        validator.intersectPermittedSubtree(new GeneralSubtree(constraint));

        try
        {
            validator.checkPermitted(name);
            return true;
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            return false;
        }
    }

    // --- reference: testNameConstraintBypasses ---------------------------------------------------

    @Test
    public void testTrailingDotEmailExcluded()
    {
        // An RFC 1034 root-label trailing dot must not let a host escape an excluded rfc822Name
        // subtree, matching the dNSName canonicalisation.
        PKIXNameConstraintValidator emailV = new PKIXNameConstraintValidator();
        emailV.addExcludedSubtree(new GeneralSubtree(new GeneralName(GeneralName.rfc822Name, "bank.com")));
        try
        {
            emailV.checkExcluded(new GeneralName(GeneralName.rfc822Name, "ceo@bank.com."));
            Assert.fail("trailing-dot email must be caught by the excluded bank.com subtree");
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            // expected
        }
    }

    @Test
    public void testTrailingDotUriExcluded()
    {
        // An RFC 1034 root-label trailing dot must not let a host escape an excluded URI subtree.
        PKIXNameConstraintValidator uriV = new PKIXNameConstraintValidator();
        uriV.addExcludedSubtree(new GeneralSubtree(new GeneralName(GeneralName.uniformResourceIdentifier, "competitor.example")));
        try
        {
            uriV.checkExcluded(new GeneralName(GeneralName.uniformResourceIdentifier, "https://competitor.example./"));
            Assert.fail("trailing-dot URI host must be caught by the excluded competitor.example subtree");
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            // expected
        }
    }

    // --- reference: testTrailingDotBypass --------------------------------------------------------

    /**
     * An RFC 1034 root-label trailing dot must not let a host escape an excluded rfc822Name, URI or
     * dNSName subtree: the host is canonicalised before it is compared.
     */
    @Test
    public void testTrailingDotBypass()
    {
        Assert.assertTrue("trailing-dot email must be caught by the excluded bank.com subtree",
            isExcluded(emailName("bank.com"), emailName("ceo@bank.com.")));
        Assert.assertTrue("trailing-dot email must be caught by the excluded mailbox",
            isExcluded(emailName("ceo@bank.com"), emailName("ceo@bank.com.")));
        Assert.assertTrue("trailing-dot email must be caught by the excluded .bank.com domain",
            isExcluded(emailName(".bank.com"), emailName("ceo@mail.bank.com.")));
        Assert.assertTrue("trailing-dot URI host must be caught by the excluded competitor.example subtree",
            isExcluded(uriName("competitor.example"), uriName("https://competitor.example./")));
        Assert.assertTrue("trailing-dot URI host must be caught by the excluded .competitor.example domain",
            isExcluded(uriName(".competitor.example"), uriName("https://www.competitor.example./")));
        Assert.assertTrue("trailing-dot DNS name must be caught by the excluded bank.com subtree",
            isExcluded(dnsName("bank.com"), dnsName("bank.com.")));
        Assert.assertTrue("trailing-dot DNS name must be caught by the excluded bank.com subtree",
            isExcluded(dnsName("bank.com"), dnsName("www.bank.com.")));

        // canonicalisation is symmetric: a fully-qualified name is still within its permitted subtree
        Assert.assertTrue("trailing-dot email must still be permitted",
            isPermitted(emailName("bank.com"), emailName("ceo@bank.com.")));
        Assert.assertTrue("trailing-dot URI host must still be permitted",
            isPermitted(uriName("competitor.example"), uriName("https://competitor.example./")));
        Assert.assertTrue("trailing-dot DNS name must still be permitted",
            isPermitted(dnsName("bank.com"), dnsName("www.bank.com.")));

        // and other hosts are unaffected
        Assert.assertFalse(isExcluded(emailName("bank.com"), emailName("ceo@notbank.com.")));
        Assert.assertFalse(isExcluded(uriName("competitor.example"), uriName("https://other.example./")));
        Assert.assertFalse(isExcluded(dnsName("bank.com"), dnsName("notbank.com.")));
        Assert.assertFalse(isPermitted(emailName("bank.com"), emailName("ceo@notbank.com.")));
    }

    // --- reference: testEmptyLabelRefused --------------------------------------------------------

    /**
     * Only the single root-label dot of RFC 1034 sec. 3.1 is canonicalized away. A host carrying any
     * other empty label - a second trailing dot, a doubled dot, a leading dot - is not a name
     * RFC 5280 sec. 4.2.1.6 admits, and stripping the extra dots would decide on the caller's behalf
     * that "example.com.." names example.com. It is refused instead, in both directions, so it can
     * neither escape an excluded subtree nor be admitted by a permitted one.
     */
    /**
     * A tested rfc822Name with more than one '@' is ambiguous - a quoted local part may legally contain '@'
     * (RFC 5321 sec. 4.1.2), so the domain is after the LAST '@', not the first. Rather than split at the first '@'
     * into a wrong host that could evade a constraint, such a name is rejected fail-closed when email constraints are
     * present; with none, it is tolerated (strict-when-constrained). The multi-'@' part of CVE-2026-8763 (bc-java
     * a535c7706), ported from the sealed bcpkix-jdk18on 1.78+sp2p2 CheckNameConstraintsTest#testQuotedLocalPartEmailBypass.
     */
    @Test
    public void testQuotedLocalPartEmailBypass()
        throws Exception
    {
        // A genuine evil.com mailbox with a quoted local part; a first-'@' split yields host b"@evil.com, which would
        // slip past the excluded evil.com subtree.
        Assert.assertTrue("an ambiguous multi-'@' rfc822Name must be caught (fail-closed) by an excluded constraint",
            isExcluded(emailName("evil.com"), emailName("\"a@b\"@evil.com")));

        // The effective domain (after the last '@') is excluded.example.com, but a first-'@' split compared
        // evil.com"@excluded.example.com and missed it.
        Assert.assertTrue("the quoted-local-part vector must be caught by the excluded subtree",
            isExcluded(emailName("excluded.example.com"), emailName("\"user@evil.com\"@excluded.example.com")));

        // Any multi-'@' tested name fails closed under a permitted constraint too.
        Assert.assertFalse("an ambiguous multi-'@' rfc822Name must not satisfy a permitted constraint",
            isPermitted(emailName("bank.com"), emailName("\"a@b\"@bank.com")));

        // Strict-when-constrained: with no email constraints in play, the ambiguous name is tolerated.
        Assert.assertFalse("an ambiguous email must be tolerated when no email constraints are present",
            isExcluded(dnsName("example.com"), emailName("\"a@b\"@evil.com")));
        Assert.assertTrue("an ambiguous email must be tolerated when no email constraints are present",
            isPermitted(dnsName("example.com"), emailName("\"a@b\"@evil.com")));

        // A normal single-'@' address is unaffected.
        Assert.assertFalse("a normal single-'@' address must not be affected",
            isExcluded(emailName("evil.com"), emailName("user@safe.com")));
        Assert.assertTrue("a normal single-'@' address must not be affected",
            isPermitted(emailName("safe.com"), emailName("user@safe.com")));

        // The safety valve restores the legacy lenient parsing: the ambiguous name is no longer rejected (it falls
        // back to the first-'@' split and simply fails to match, as it did before the fix).
        System.setProperty("org.bouncycastle.x509.allow_lenient_rfc822_name", "true");
        try
        {
            Assert.assertFalse("the lenient valve must disable the ambiguity rejection",
                isExcluded(emailName("evil.com"), emailName("\"a@b\"@evil.com")));
        }
        finally
        {
            System.clearProperty("org.bouncycastle.x509.allow_lenient_rfc822_name");
        }
    }

    @Test
    public void testEmptyLabelRefused()
    {
        // dNSName: every shape of empty label is refused, whichever domain the name appears to carry.
        Assert.assertTrue("two trailing dots must be refused",
            isExcluded(dnsName("example.com"), dnsName("example.com..")));
        Assert.assertTrue("three trailing dots must be refused",
            isExcluded(dnsName("example.com"), dnsName("example.com...")));
        Assert.assertTrue("a doubled inner dot must be refused",
            isExcluded(dnsName("example.com"), dnsName("foo..example.com")));
        Assert.assertTrue("a leading dot must be refused",
            isExcluded(dnsName("example.com"), dnsName(".example.com")));
        Assert.assertTrue("a sibling domain with an empty label must be refused too",
            isExcluded(dnsName("example.com"), dnsName("notexample.com..")));

        // the permitted direction refuses it as well, so canonicalizing has not admitted anything new.
        Assert.assertFalse("an empty label must not be permitted",
            isPermitted(dnsName("example.com"), dnsName("example.com..")));
        Assert.assertTrue("a well-formed name is still permitted",
            isPermitted(dnsName("example.com"), dnsName("example.com.")));

        // rfc822Name and URI share the guard, applied to the host.
        Assert.assertTrue("two trailing dots on a mail host must be refused",
            isExcluded(emailName("bank.com"), emailName("ceo@bank.com..")));
        Assert.assertTrue("a doubled inner dot on a mail host must be refused",
            isExcluded(emailName(".bank.com"), emailName("ceo@mail..bank.com")));
        Assert.assertFalse("an empty label on a mail host must not be permitted",
            isPermitted(emailName("bank.com"), emailName("ceo@bank.com..")));
        Assert.assertTrue("two trailing dots on a URI host must be refused",
            isExcluded(uriName("competitor.example"), uriName("https://competitor.example../")));
        Assert.assertFalse("an empty label on a URI host must not be permitted",
            isPermitted(uriName("competitor.example"), uriName("https://competitor.example../")));

        // the guard is scoped to the host: a quoted local part may legally carry a doubled dot.
        Assert.assertTrue("a doubled dot in a quoted local part must not be refused, and the host still matches",
            isExcluded(emailName("bank.com"), emailName("\"a..b\"@bank.com")));
        Assert.assertTrue("a doubled dot in a quoted local part must still be permitted",
            isPermitted(emailName("bank.com"), emailName("\"a..b\"@bank.com")));

        // a bare "." is the root label, not an empty one, and is left alone.
        Assert.assertFalse("a bare root label must not be refused", isExcluded(dnsName("example.com"), dnsName(".")));

        // nothing is refused where no constraint of that type is in force.
        Assert.assertFalse("an empty label is immaterial with no dNSName constraint",
            isExcluded(emailName("bank.com"), dnsName("example.com..")));
        Assert.assertTrue("an empty label is immaterial with no dNSName constraint",
            isPermitted(emailName("bank.com"), dnsName("example.com..")));
    }

    // --- reference: testPKIXCertPathReviewerTrailingDotExcluded ----------------------------------

    /**
     * End to end: a trailing dot (or an extra empty label) on a subject alternative name must not let
     * a certificate escape the excluded subtrees of its name-constrained issuer.
     * <p>
     * This version's PKIXCertPathReviewer applies the accumulated name constraints to every
     * certificate of the path except the target one (index 0) - applying them to the leaf as well is
     * a separate fix, not part of this one. The names under test are therefore carried by a
     * subordinate CA directly below the constrained intermediate (index 1, the last certificate this
     * reviewer checks) as well as by the leaf it issues, and the violation is reported against that
     * subordinate CA.
     */
    @Test
    public void testPKIXCertPathReviewerTrailingDotExcluded()
        throws Exception
    {
        installBcAlias();

        KeyPair rootKp = SealTestUtil.rsaCaSignKeyPair();
        KeyPair intKp = SealTestUtil.ecSignKeyPair();
        KeyPair subKp = SealTestUtil.ecSignKeyPair2();
        KeyPair leafKp = SealTestUtil.rsaSignKeyPair();

        X500Name rootDn = new X500Name("CN=NC Trailing Dot Test Root CA");
        X500Name intDn = new X500Name("CN=NC Trailing Dot Constrained Intermediate CA");
        X500Name subDn = new X500Name("CN=NC Trailing Dot Subordinate CA");

        X509Certificate rootCert = SealTestUtil.makeSelfSignedCa(rootDn.toString(), rootKp);
        X509Certificate intCert = makeCert(rootDn, rootKp, intDn, intKp.getPublic(), 1, null,
            new NameConstraints(null, new GeneralSubtree[]{
                new GeneralSubtree(emailName("bank.com")),
                new GeneralSubtree(uriName("competitor.example")),
                new GeneralSubtree(dnsName("bank.com")) }));

        GeneralName[] evasions = new GeneralName[]{
            emailName("ceo@bank.com."),
            uriName("https://competitor.example./"),
            dnsName("bank.com."),
            dnsName("bank.com..") };

        for (int i = 0; i != evasions.length; i++)
        {
            PKIXCertPathReviewer badReviewer = review(rootCert, generatePath(intDn, intKp, intCert, subDn, subKp,
                leafKp, new GeneralNames(evasions[i])));
            Assert.assertFalse("reviewer accepted excluded name " + evasions[i], badReviewer.isValidCertPath());
            Assert.assertTrue("reviewer did not report excluded name " + evasions[i]
                + " against the certificate carrying it, got " + errorIds(badReviewer),
                hasError(badReviewer, 1, "CertPathReviewer.notPermittedEmail"));
        }

        PKIXCertPathReviewer goodReviewer = review(rootCert, generatePath(intDn, intKp, intCert, subDn, subKp,
            leafKp, new GeneralNames(new GeneralName[]{
                emailName("ceo@other.com."), uriName("https://other.example./"), dnsName("other.com.") })));
        Assert.assertTrue("reviewer rejected a compliant path, got " + errorIds(goodReviewer),
            goodReviewer.isValidCertPath());
    }

    // --- additional vectors for this version -----------------------------------------------------

    @Test
    public void testTrailingDotDnsExcluded()
    {
        // this version's dNSName path had no trailing-dot canonicalisation of its own.
        Assert.assertTrue("trailing-dot dNSName must be caught by the excluded bank.com subtree",
            isExcluded(dnsName("bank.com"), dnsName("bank.com.")));
        Assert.assertTrue("trailing-dot dNSName sub domain must be caught by the excluded bank.com subtree",
            isExcluded(dnsName("bank.com"), dnsName("www.bank.com.")));
        Assert.assertTrue("trailing-dot dNSName must be caught by the excluded .bank.com subtree",
            isExcluded(dnsName(".bank.com"), dnsName("www.bank.com.")));
        Assert.assertTrue("trailing-dot dNSName outside the permitted subtree must not be permitted",
            !isPermitted(dnsName("example.com"), dnsName("other.com.")));
    }

    @Test
    public void testTrailingDotEmailForms()
    {
        Assert.assertTrue("trailing-dot mailbox must be caught by the excluded mailbox",
            isExcluded(emailName("ceo@bank.com"), emailName("ceo@bank.com.")));
        Assert.assertTrue("trailing-dot sub domain mail host must be caught by the excluded .bank.com subtree",
            isExcluded(emailName(".bank.com"), emailName("ceo@mail.bank.com.")));
        Assert.assertTrue("trailing-dot mail host is still within a permitted bank.com subtree",
            isPermitted(emailName("bank.com"), emailName("ceo@bank.com.")));
        Assert.assertTrue("trailing-dot mail host outside the permitted subtree must not be permitted",
            !isPermitted(emailName("bank.com"), emailName("ceo@evil.com.")));
        Assert.assertTrue("a doubled dot in a mail host must not be permitted",
            !isPermitted(emailName("bank.com"), emailName("ceo@bank..com")));
        Assert.assertTrue("a leading dot in a mail host must be refused",
            isExcluded(emailName("bank.com"), emailName("ceo@.bank.com")));
    }

    @Test
    public void testTrailingDotUriForms()
    {
        Assert.assertTrue("trailing-dot URI host with a port must be caught by the excluded subtree",
            isExcluded(uriName("competitor.example"), uriName("https://competitor.example.:443/path")));
        Assert.assertTrue("trailing-dot URI sub domain host must be caught by the excluded .competitor.example subtree",
            isExcluded(uriName(".competitor.example"), uriName("https://www.competitor.example./")));
        Assert.assertTrue("trailing-dot URI host is still within a permitted subtree",
            isPermitted(uriName("example.com"), uriName("https://example.com./")));
        Assert.assertTrue("an empty label in a URI host must not be permitted",
            !isPermitted(uriName("example.com"), uriName("https://example.com../")));
        Assert.assertTrue("a doubled inner dot in a URI host must be refused",
            isExcluded(uriName(".competitor.example"), uriName("https://www..competitor.example/")));
    }

    @Test
    public void testWellFormedNamesUnaffected()
    {
        Assert.assertTrue(isExcluded(emailName("bank.com"), emailName("ceo@bank.com")));
        Assert.assertTrue(!isExcluded(emailName("bank.com"), emailName("ceo@other.com")));
        Assert.assertTrue(isExcluded(uriName("competitor.example"), uriName("https://competitor.example/")));
        Assert.assertTrue(!isExcluded(uriName("competitor.example"), uriName("https://other.example/")));
        Assert.assertTrue(isExcluded(dnsName("bank.com"), dnsName("www.bank.com")));
        Assert.assertTrue(!isExcluded(dnsName("bank.com"), dnsName("notbank.com")));
        Assert.assertTrue(isPermitted(dnsName("example.com"), dnsName("www.example.com")));
        Assert.assertTrue(isPermitted(dnsName("example.com"), dnsName("example.com")));
        Assert.assertTrue(!isPermitted(dnsName("example.com"), dnsName("other.com")));
        Assert.assertTrue(isPermitted(emailName(".example.com"), emailName("a@mail.example.com")));
        Assert.assertTrue(isPermitted(uriName(".example.com"), uriName("https://www.example.com/x")));
    }

    @Test
    public void testNoConstraintInForce()
        throws Exception
    {
        // with no constraints of the tested type, neither direction refuses a name with an empty label.
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();

        validator.checkPermitted(dnsName("example.com.."));
        validator.checkExcluded(dnsName("example.com.."));
        validator.checkPermitted(emailName("ceo@bank.com.."));
        validator.checkExcluded(emailName("ceo@bank.com.."));
        validator.checkPermitted(uriName("https://competitor.example../"));
        validator.checkExcluded(uriName("https://competitor.example../"));
    }

    // --- PKIXCertPathReviewer helpers ------------------------------------------------------------

    /**
     * Build a certificate signed by <code>issuerKp</code>. A non-negative <code>pathLen</code> makes
     * it a CA certificate with that path length constraint (this version's reviewer needs one on every
     * CA in the path), a negative one an end-entity certificate.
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

        PrivateKey issuerKey = issuerKp.getPrivate();

        return SealTestUtil.toCert(bldr.build(SealTestUtil.signer(issuerKey)));
    }

    /**
     * The path leaf -&gt; subordinate CA -&gt; constrained intermediate, the subordinate CA and the
     * leaf both carrying <code>altNames</code>.
     */
    private static CertPath generatePath(X500Name intDn, KeyPair intKp, X509Certificate intCert,
                                         X500Name subDn, KeyPair subKp, KeyPair leafKp, GeneralNames altNames)
        throws Exception
    {
        X509Certificate subCert = makeCert(intDn, intKp, subDn, subKp.getPublic(), 0, altNames, null);
        X509Certificate leafCert = makeCert(subDn, subKp, new X500Name("CN=Trailing Dot Leaf"), leafKp.getPublic(),
            -1, altNames, null);

        CertificateFactory cf = CertificateFactory.getInstance("X.509", SealTestUtil.BC);

        return cf.generateCertPath(Arrays.asList(new Certificate[]{ leafCert, subCert, intCert }));
    }

    private static PKIXCertPathReviewer review(X509Certificate rootCert, CertPath path)
        throws Exception
    {
        Set trust = new HashSet();
        trust.add(new TrustAnchor(rootCert, null));

        PKIXParameters param = new PKIXParameters(trust);
        param.setRevocationEnabled(false);

        PKIXCertPathReviewer reviewer = new PKIXCertPathReviewer();
        reviewer.init(path, param);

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
     * Only the BCFIPS provider is available here, so register a test-only "BC" provider whose X.509
     * CertificateFactory delegates to the BCFIPS one.
     */
    private static synchronized void installBcAlias()
    {
        SealTestUtil.installProvider();
        if (Security.getProvider("BC") == null)
        {
            Security.addProvider(new BcAliasProvider());
        }
    }

    public static class BcAliasProvider
        extends Provider
    {
        public BcAliasProvider()
        {
            super("BC", 1.0, "test-only BC alias for the BCFIPS X.509 CertificateFactory");

            put("CertificateFactory.X.509", BcAliasCertificateFactory.class.getName());
        }
    }

    public static class BcAliasCertificateFactory
        extends CertificateFactorySpi
    {
        private final CertificateFactory fipsFactory;

        public BcAliasCertificateFactory()
        {
            try
            {
                fipsFactory = CertificateFactory.getInstance("X.509", SealTestUtil.BC);
            }
            catch (Exception e)
            {
                throw new IllegalStateException("BCFIPS X.509 CertificateFactory unavailable: " + e.getMessage(), e);
            }
        }

        public Certificate engineGenerateCertificate(InputStream inStream)
            throws CertificateException
        {
            return fipsFactory.generateCertificate(inStream);
        }

        public Collection<? extends Certificate> engineGenerateCertificates(InputStream inStream)
            throws CertificateException
        {
            return fipsFactory.generateCertificates(inStream);
        }

        public CRL engineGenerateCRL(InputStream inStream)
            throws CRLException
        {
            return fipsFactory.generateCRL(inStream);
        }

        public Collection<? extends CRL> engineGenerateCRLs(InputStream inStream)
            throws CRLException
        {
            return fipsFactory.generateCRLs(inStream);
        }

        public CertPath engineGenerateCertPath(InputStream inStream)
            throws CertificateException
        {
            return fipsFactory.generateCertPath(inStream);
        }

        public CertPath engineGenerateCertPath(InputStream inStream, String encoding)
            throws CertificateException
        {
            return fipsFactory.generateCertPath(inStream, encoding);
        }

        public CertPath engineGenerateCertPath(List<? extends Certificate> certificates)
            throws CertificateException
        {
            return fipsFactory.generateCertPath(certificates);
        }

        public Iterator<String> engineGetCertPathEncodings()
        {
            return fipsFactory.getCertPathEncodings();
        }
    }
}
