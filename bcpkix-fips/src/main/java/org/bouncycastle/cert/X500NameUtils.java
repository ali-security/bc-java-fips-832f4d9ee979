package org.bouncycastle.cert;

import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.IETFUtils;

/**
 * Utility for comparing X.500 names reached from untrusted data in n log n time in their
 * number of RDNs.
 */
public final class X500NameUtils
{
    private X500NameUtils()
    {
    }

    /**
     * Compare two names as X500Name.equals() does for the standard styles: the same
     * multiset of RDNs, each RDN compared by IETFUtils.rDNAreEqual(). This mirrors the
     * AbstractX500NameStyle.areEqual() fix of bc-java a81e92e7 - the RDNs are compared position
     * by position, forward or, when the first attribute types differ, in reverse, and only when
     * that fails are the canonical forms of both sides sorted and compared in step - so a name
     * taken from a message costs n log n in its number of RDNs rather than the n squared of a
     * pairwise search. The copy of areEqual() the names would otherwise use lives in the
     * provider, not in this jar, so callers in this jar comparing names taken from a message,
     * certificate or CRL use this method instead. Unlike X500Name.equals() the name's style is
     * not consulted. A null name is equal only to another null name.
     */
    public static boolean areEqual(X500Name a, X500Name b)
    {
        if (a == b)
        {
            return true;
        }

        if (a == null || b == null)
        {
            return false;
        }

        try
        {
            if (a.toASN1Primitive().equals(b.toASN1Primitive()))
            {
                return true;
            }

            return rdnsAreEqual(a, b);
        }
        catch (Exception e)
        {
            return false;
        }
    }

    private static boolean rdnsAreEqual(X500Name name1, X500Name name2)
    {
        if (name1.getRDNs().length != name2.getRDNs().length)
        {
            return false;
        }

        RDN[] rdns1 = name1.getRDNs();
        RDN[] rdns2 = name2.getRDNs();
        int count = rdns1.length;

        if (count == 0)
        {
            return true;
        }

        boolean reverse = false;

        AttributeTypeAndValue first1 = rdns1[0].getFirst();
        AttributeTypeAndValue first2 = rdns2[0].getFirst();

        if (first1 != null && first2 != null)
        {
            reverse = !first1.getType().equals(first2.getType());  // guess forward
        }

        boolean positional = true;
        for (int i = 0; i != count && positional; i++)
        {
            positional = IETFUtils.rDNAreEqual(rdns1[i], rdns2[reverse ? count - 1 - i : i]);
        }

        if (positional)
        {
            return true;
        }

        // the same RDNs in some other order: sort each side's canonical forms and compare in step
        RDNKey[] keys1 = canonicalKeys(rdns1);
        RDNKey[] keys2 = canonicalKeys(rdns2);

        java.util.Arrays.sort(keys1);
        java.util.Arrays.sort(keys2);

        for (int i = 0; i != count; i++)
        {
            if (keys1[i].compareTo(keys2[i]) != 0)
            {
                return false;
            }
        }

        return true;
    }

    private static RDNKey[] canonicalKeys(RDN[] rdns)
    {
        RDNKey[] keys = new RDNKey[rdns.length];

        for (int i = 0; i != rdns.length; i++)
        {
            keys[i] = new RDNKey(rdns[i]);
        }

        return keys;
    }

    /**
     * The canonical form of one RDN: its attribute types and canonical values in order, the
     * relation IETFUtils.rDNAreEqual applies, held as separate strings so no delimiter can be
     * confused with value content.
     */
    private static final class RDNKey
        implements Comparable
    {
        private final String[] types;
        private final String[] values;

        RDNKey(RDN rdn)
        {
            AttributeTypeAndValue[] atvs = rdn.getTypesAndValues();

            types = new String[atvs.length];
            values = new String[atvs.length];

            for (int i = 0; i != atvs.length; i++)
            {
                types[i] = atvs[i].getType().getId();
                values[i] = IETFUtils.canonicalString(atvs[i].getValue());
            }
        }

        public int compareTo(Object o)
        {
            RDNKey other = (RDNKey)o;

            if (types.length != other.types.length)
            {
                return types.length < other.types.length ? -1 : 1;
            }

            for (int i = 0; i != types.length; i++)
            {
                int cmp = types[i].compareTo(other.types[i]);
                if (cmp != 0)
                {
                    return cmp;
                }

                cmp = values[i].compareTo(other.values[i]);
                if (cmp != 0)
                {
                    return cmp;
                }
            }

            return 0;
        }
    }
}
