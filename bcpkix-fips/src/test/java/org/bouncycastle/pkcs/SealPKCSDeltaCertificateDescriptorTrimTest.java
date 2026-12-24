package org.bouncycastle.pkcs;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.asn1.x509.Time;
import org.bouncycastle.cert.test.SealDeltaCertificateDescriptorTrimTest;
import org.junit.Assert;
import org.junit.Test;

/**
 * CVE-2026-103611 / SEAL-2026-NDKDB, the org.bouncycastle.pkcs copy of DeltaCertificateDescriptor (package-private, so
 * this test sits in its package): trimDeltaCertificateDescriptor compares the descriptor's issuer and subject with the
 * base certificate's through X500NameUtils.areEqual rather than the quadratic X500Name.equals.
 */
public class SealPKCSDeltaCertificateDescriptorTrimTest
{
    private static DeltaCertificateDescriptor trim(X500Name issuer, X500Name subject, TBSCertificate base, SubjectPublicKeyInfo spki)
    {
        DeltaCertificateDescriptor descriptor = new DeltaCertificateDescriptor(new ASN1Integer(2),
            SealDeltaCertificateDescriptorTrimTest.SIG_ALG, issuer,
            new Validity(new Time(new java.util.Date(1000000000000L)), new Time(new java.util.Date(1100000000000L))),
            subject, spki, null, new DERBitString(new byte[4]));
        // trimTo is the public entry to the private static trimDeltaCertificateDescriptor
        return descriptor.trimTo(base, null);
    }

    private static SealDeltaCertificateDescriptorTrimTest.Timed trimmingOf(final X500Name plain, final X500Name reordered, final SubjectPublicKeyInfo spki)
    {
        final TBSCertificate base = SealDeltaCertificateDescriptorTrimTest.tbs(reordered, reordered, spki);
        return new SealDeltaCertificateDescriptorTrimTest.Timed()
        {
            public void run()
            {
                trim(plain, plain, base, spki);
            }
        };
    }

    @Test
    public void testEqualNamesInAnyOrderAreTrimmed()
        throws Exception
    {
        SubjectPublicKeyInfo spki = SealDeltaCertificateDescriptorTrimTest.spki();
        X500Name plain = new X500Name("CN=Test, O=Bouncy Castle, C=AU");
        X500Name reordered = new X500Name("C=AU, O=Bouncy Castle, CN=Test");
        X500Name other = new X500Name("CN=Other, O=Bouncy Castle, C=AU");

        DeltaCertificateDescriptor same = trim(plain, plain, SealDeltaCertificateDescriptorTrimTest.tbs(reordered, reordered, spki), spki);
        Assert.assertNull(same.getIssuer());
        Assert.assertNull(same.getSubject());

        DeltaCertificateDescriptor differs = trim(plain, plain, SealDeltaCertificateDescriptorTrimTest.tbs(other, other, spki), spki);
        Assert.assertEquals(plain, differs.getIssuer());
        Assert.assertEquals(plain, differs.getSubject());
    }

    @Test
    public void testReorderedLargeNamesStayLinear()
        throws Exception
    {
        int n = 800;
        SubjectPublicKeyInfo spki = SealDeltaCertificateDescriptorTrimTest.spki();
        X500Name plain = SealDeltaCertificateDescriptorTrimTest.makeLargeName(n, false);
        X500Name reordered = SealDeltaCertificateDescriptorTrimTest.makeLargeName(n, true);
        X500Name largePlain = SealDeltaCertificateDescriptorTrimTest.makeLargeName(8 * n, false);
        X500Name largeReordered = SealDeltaCertificateDescriptorTrimTest.makeLargeName(8 * n, true);

        Assert.assertNull(trim(largePlain, largePlain, SealDeltaCertificateDescriptorTrimTest.tbs(largeReordered, largeReordered, spki), spki).getSubject());

        SealDeltaCertificateDescriptorTrimTest.assertLinearGrowth("pkcs DeltaCertificateDescriptor.trim",
            trimmingOf(plain, reordered, spki), trimmingOf(largePlain, largeReordered, spki));
    }
}
