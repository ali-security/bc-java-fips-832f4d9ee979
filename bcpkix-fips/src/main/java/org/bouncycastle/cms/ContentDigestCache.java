package org.bouncycastle.cms;

import java.util.Map;
import java.util.TreeMap;

import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.util.Properties;

/**
 * The digests of one SignedData's content, computed while its signers are verified and keyed on
 * the digest algorithm identifier, so that signers sharing an algorithm digest the content once.
 * The number of distinct algorithms held is bounded by the "org.bouncycastle.cms.max_digest_algorithms"
 * property: unset or 0, the default, leaves the number unlimited.
 */
final class ContentDigestCache
{
    /**
     * The largest number of distinct digest algorithms BC will compute over the content of one
     * SignedData message: the content digests CMSSignedData computes while its signers are verified
     * (one per digest algorithm, shared by the signers using it) and the digest calculators
     * CMSSignedDataParser runs over the content for the message's digestAlgorithms field. Each
     * algorithm beyond the limit raises a CMSException. Unset or 0, the default, leaves the number
     * unlimited, so the work a sender can demand is the content length times the algorithms it
     * names. Read via {@link Properties#asInteger(String, int)}.
     */
    static final String MAX_DIGEST_ALGORITHMS = "org.bouncycastle.cms.max_digest_algorithms";

    private final Map digests = new TreeMap(CMSUtils.ALGORITHM_IDENTIFIER_ORDER);
    private final int limit = Properties.asInteger(MAX_DIGEST_ALGORITHMS, 0);

    synchronized byte[] get(AlgorithmIdentifier digestAlgorithm)
    {
        return (byte[])digests.get(digestAlgorithm);
    }

    /**
     * Check that a digest under the algorithm could be added, before the work of computing it.
     */
    synchronized void checkRoom(AlgorithmIdentifier digestAlgorithm)
        throws CMSException
    {
        if (!digests.containsKey(digestAlgorithm))
        {
            checkLimit(limit, digests.size() + 1);
        }
    }

    synchronized void put(AlgorithmIdentifier digestAlgorithm, byte[] digest)
        throws CMSException
    {
        checkRoom(digestAlgorithm);

        digests.put(digestAlgorithm, digest);
    }

    static void checkLimit(int limit, int count)
        throws CMSException
    {
        if (limit > 0 && count > limit)
        {
            throw new CMSException("number of digest algorithms exceeds the limit of " + limit);
        }
    }
}
