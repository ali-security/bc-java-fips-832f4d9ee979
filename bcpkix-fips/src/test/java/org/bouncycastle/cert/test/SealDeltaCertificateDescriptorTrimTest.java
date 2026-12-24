package org.bouncycastle.cert.test;

import java.math.BigInteger;
import java.util.Date;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.asn1.x509.Time;
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator;
import org.bouncycastle.cert.DeltaCertificateDescriptor;
import org.bouncycastle.cert.Validity;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.Test;

/**
 * CVE-2026-103611 / SEAL-2026-NDKDB: trimDeltaCertificateDescriptor compared the issuer and subject of a delta
 * certificate descriptor with those of the base certificate using X500Name.equals, which is quadratic in the number
 * of RDNs when the names list them in a different order. The comparison now goes through X500NameUtils.areEqual.
 * <p>
 * Not in the sibling bcpkix-jdk18on 1.78+sp2p2, which has no DeltaCertificateDescriptor; this tree does, in both
 * org.bouncycastle.cert (tested here) and org.bouncycastle.pkcs (package-private, tested by
 * org.bouncycastle.pkcs.SealPKCSDeltaCertificateDescriptorTrimTest, which reuses this class's helpers). The check is on
 * how the time grows, as in SealCMSStoresLinearTest.
 */
public class SealDeltaCertificateDescriptorTrimTest
{
    public interface Timed
    {
        void run()
            throws Exception;
    }

    public static final AlgorithmIdentifier SIG_ALG = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);

    public static X500Name makeLargeName(int n, boolean reordered)
    {
        ASN1EncodableVector rdns = new ASN1EncodableVector();
        for (int k = 0; k < n; k++)
        {
            String s = Integer.toString(reordered ? n - 1 - k : k, 36);
            ASN1Encodable v = reordered ? (ASN1Encodable)new DERUTF8String(s) : new DERPrintableString(s);
            rdns.add(new DERSet(new DERSequence(new ASN1Encodable[]{ BCStyle.CN, v })));
        }
        return X500Name.getInstance(new DERSequence(rdns));
    }

    public static SubjectPublicKeyInfo spki()
        throws Exception
    {
        return SubjectPublicKeyInfo.getInstance(SealTestUtil.generateEc().getPublic().getEncoded());
    }

    public static TBSCertificate tbs(X500Name issuer, X500Name subject, SubjectPublicKeyInfo spki)
    {
        V3TBSCertificateGenerator gen = new V3TBSCertificateGenerator();
        gen.setSerialNumber(new ASN1Integer(BigInteger.ONE));
        gen.setSignature(SIG_ALG);
        gen.setIssuer(issuer);
        gen.setStartDate(new Time(new Date(1000000000000L)));
        gen.setEndDate(new Time(new Date(1100000000000L)));
        gen.setSubject(subject);
        gen.setSubjectPublicKeyInfo(spki);
        return gen.generateTBSCertificate();
    }

    public static Validity validity()
    {
        return new Validity(new Time(new Date(1000000000000L)), new Time(new Date(1100000000000L)));
    }

    /** Trim a cert-package descriptor against a base certificate whose names are the reordered form. */
    private static DeltaCertificateDescriptor trimCert(X500Name issuer, X500Name subject, TBSCertificate base, SubjectPublicKeyInfo spki)
    {
        DeltaCertificateDescriptor descriptor = new DeltaCertificateDescriptor(new ASN1Integer(2), SIG_ALG, issuer,
            validity(), subject, spki, null, new DERBitString(new byte[4]));
        return DeltaCertificateDescriptor.trimDeltaCertificateDescriptor(descriptor, base, null);
    }

    private static long timeOf(Timed timed)
        throws Exception
    {
        long start = System.nanoTime();
        long elapsed;
        int count = 0;
        do
        {
            timed.run();
            count++;
            elapsed = System.nanoTime() - start;
        }
        while (elapsed < 20000000L);
        return elapsed / count;
    }

    public static void assertLinearGrowth(String what, Timed small, Timed large)
        throws Exception
    {
        long smallTime = 0;
        long largeTime = 0;
        for (int attempt = 0; attempt != 3; attempt++)
        {
            smallTime = Long.MAX_VALUE;
            largeTime = Long.MAX_VALUE;
            for (int round = 0; round != 3; round++)
            {
                smallTime = Math.min(smallTime, timeOf(small));
                largeTime = Math.min(largeTime, timeOf(large));
            }
            if (largeTime < 24 * smallTime)
            {
                return;
            }
        }
        Assert.assertTrue(what + " time grew by " + (largeTime / Math.max(smallTime, 1L)) + "x for 8x the input ("
            + smallTime / 1000000 + "ms, " + largeTime / 1000000 + "ms)", largeTime < 24 * smallTime);
    }

    @Test
    public void testEqualNamesInAnyOrderAreTrimmed()
        throws Exception
    {
        SubjectPublicKeyInfo spki = spki();
        X500Name plain = new X500Name("CN=Test, O=Bouncy Castle, C=AU");
        X500Name reordered = new X500Name("C=AU, O=Bouncy Castle, CN=Test");
        X500Name other = new X500Name("CN=Other, O=Bouncy Castle, C=AU");

        DeltaCertificateDescriptor same = trimCert(plain, plain, tbs(reordered, reordered, spki), spki);
        Assert.assertNull(same.getIssuer());
        Assert.assertNull(same.getSubject());

        DeltaCertificateDescriptor differs = trimCert(plain, plain, tbs(other, other, spki), spki);
        Assert.assertEquals(plain, differs.getIssuer());
        Assert.assertEquals(plain, differs.getSubject());

    }

    private static Timed trimmingOf(final X500Name plain, final X500Name reordered, final SubjectPublicKeyInfo spki)
    {
        final TBSCertificate base = tbs(reordered, reordered, spki);
        return new Timed()
        {
            public void run()
            {
                trimCert(plain, plain, base, spki);
            }
        };
    }

    @Test
    public void testReorderedLargeNamesStayLinear()
        throws Exception
    {
        int n = 800;
        SubjectPublicKeyInfo spki = spki();
        X500Name plain = makeLargeName(n, false);
        X500Name reordered = makeLargeName(n, true);
        X500Name largePlain = makeLargeName(8 * n, false);
        X500Name largeReordered = makeLargeName(8 * n, true);

        Assert.assertNull(trimCert(largePlain, largePlain, tbs(largeReordered, largeReordered, spki), spki).getIssuer());

        assertLinearGrowth("DeltaCertificateDescriptor.trim", trimmingOf(plain, reordered, spki),
            trimmingOf(largePlain, largeReordered, spki));
    }
}
