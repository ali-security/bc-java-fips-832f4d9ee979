package org.bouncycastle.cert.test;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.cert.X500NameUtils;
import org.junit.Assert;
import org.junit.Test;

/**
 * CVE-2026-103611 / SEAL-2026-NDKDB: X500Name.equals is quadratic in the number of RDNs when the names list
 * them in a different order, and names in a message are the sender's. X500NameUtils.areEqual compares the
 * RDN multisets in n log n.
 * <p>
 * Ported from the sealed bcpkix-jdk18on 1.78+sp2p2 X500NameUtilsTest (JUnit 3) to JUnit 4.
 */
public class SealX500NameUtilsTest
{
    private static X500Name nameOf(String[] values)
    {
        ASN1EncodableVector rdns = new ASN1EncodableVector();
        for (int i = 0; i != values.length; i++)
        {
            rdns.add(new DERSet(new DERSequence(new ASN1Encodable[]{ BCStyle.CN, new DERUTF8String(values[i]) })));
        }
        return X500Name.getInstance(new DERSequence(rdns));
    }

    private static X500Name largeName(int n, boolean reversedPrintable, int changed)
    {
        ASN1EncodableVector rdns = new ASN1EncodableVector();
        for (int k = 0; k < n; k++)
        {
            int index = reversedPrintable ? n - 1 - k : k;
            String s = Integer.toString(index == changed ? n : index, 36);
            ASN1Encodable value = reversedPrintable ? (ASN1Encodable)new DERPrintableString(s) : new DERUTF8String(s);
            rdns.add(new DERSet(new DERSequence(new ASN1Encodable[]{ BCStyle.CN, value })));
        }
        return X500Name.getInstance(new DERSequence(rdns));
    }

    @Test
    public void testEquality()
    {
        Assert.assertTrue(X500NameUtils.areEqual(null, null));
        Assert.assertFalse(X500NameUtils.areEqual(nameOf(new String[]{ "a" }), null));
        Assert.assertFalse(X500NameUtils.areEqual(null, nameOf(new String[]{ "a" })));

        Assert.assertTrue(X500NameUtils.areEqual(new X500Name("CN=Test, O=Bouncy Castle, C=AU"), new X500Name("CN=Test, O=Bouncy Castle, C=AU")));
        Assert.assertTrue(X500NameUtils.areEqual(new X500Name("CN=Test, O=Bouncy Castle, C=AU"), new X500Name("C=AU, O=Bouncy Castle, CN=Test")));
        Assert.assertTrue(X500NameUtils.areEqual(new X500Name("CN=Test, O=Bouncy Castle, C=AU"), new X500Name("O=Bouncy Castle, CN=test, C=au")));
        Assert.assertFalse(X500NameUtils.areEqual(new X500Name("CN=Test, O=Bouncy Castle, C=AU"), new X500Name("CN=Test, O=Bouncy Castle, C=NZ")));

        // equality is on the multiset of RDNs
        Assert.assertTrue(X500NameUtils.areEqual(nameOf(new String[]{ "a", "a", "b" }), nameOf(new String[]{ "b", "a", "a" })));
        Assert.assertTrue(X500NameUtils.areEqual(nameOf(new String[]{ "a", "b", "a" }), nameOf(new String[]{ "a", "a", "b" })));
        Assert.assertFalse(X500NameUtils.areEqual(nameOf(new String[]{ "a", "a", "b" }), nameOf(new String[]{ "a", "b", "b" })));
        Assert.assertFalse(X500NameUtils.areEqual(nameOf(new String[]{ "a", "b" }), nameOf(new String[]{ "a", "b", "c" })));
        Assert.assertTrue(X500NameUtils.areEqual(nameOf(new String[]{ "A", "b c" }), nameOf(new String[]{ "b  C", "a" })));
        Assert.assertFalse(X500NameUtils.areEqual(nameOf(new String[]{ "ab", "c" }), nameOf(new String[]{ "c", "a b" })));
    }

    private static long minCompareNanos(X500Name plain, X500Name reordered, X500Name altered, int runs)
    {
        long best = Long.MAX_VALUE;
        for (int i = 0; i != runs; i++)
        {
            long start = System.nanoTime();
            X500NameUtils.areEqual(plain, reordered);
            X500NameUtils.areEqual(reordered, plain);
            X500NameUtils.areEqual(plain, altered);
            X500NameUtils.areEqual(altered, plain);
            best = Math.min(best, System.nanoTime() - start);
        }
        return best;
    }

    /**
     * The check is on how the comparison time grows rather than on a wall-clock bound, so it holds on
     * a slow or loaded machine: eight times the RDNs should cost about eight times as much, where a
     * quadratic comparison costs about sixty-four times as much.
     */
    @Test
    public void testLargeReorderedNamesStayLinear()
    {
        int small = 1000;
        int large = 8 * small;
        X500Name plain = largeName(large, false, -1);
        X500Name reordered = largeName(large, true, -1);
        X500Name altered = largeName(large, true, large / 2);

        Assert.assertTrue("reordered large names not equal", X500NameUtils.areEqual(plain, reordered) && X500NameUtils.areEqual(reordered, plain));
        Assert.assertFalse("altered large name equal", X500NameUtils.areEqual(plain, altered) || X500NameUtils.areEqual(altered, plain));

        long smallTime = 0;
        long largeTime = 0;
        for (int attempt = 0; attempt != 3; attempt++)
        {
            smallTime = minCompareNanos(largeName(small, false, -1), largeName(small, true, -1), largeName(small, true, small / 2), 5);
            largeTime = minCompareNanos(plain, reordered, altered, 5);
            if (largeTime < 24 * smallTime)
            {
                return;
            }
        }
        Assert.assertTrue("X500NameUtils.areEqual time grew by " + (largeTime / Math.max(smallTime, 1L)) + "x for 8x the RDNs ("
            + smallTime / 1000000 + "ms, " + largeTime / 1000000 + "ms)", largeTime < 24 * smallTime);
    }
}
