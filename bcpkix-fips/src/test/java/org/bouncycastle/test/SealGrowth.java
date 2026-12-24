package org.bouncycastle.test;

import java.util.HashMap;
import java.util.Map;
import java.util.Random;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Integers;
import org.junit.Assert;

/**
 * Helpers for the Seal "stays linear" tests: a growth-ratio check instead of a wall-clock bound, and OIDs that
 * share one ASN1ObjectIdentifier.hashCode().
 */
public class SealGrowth
{
    public interface Timed
    {
        void run()
            throws Exception;
    }

    private SealGrowth()
    {
    }

    /**
     * The large case, eight times the input of the small one, must take less than 24 times as long. The two are
     * timed alternately and the fastest of the rounds kept; a noisy comparison is repeated before it is reported,
     * as quadratic work grows about sixty-four times and so fails every attempt.
     */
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

    /**
     * 2^log2n distinct OIDs under 1.3 whose ASN1ObjectIdentifier.hashCode() values coincide, for a distribution in
     * which that hash is the dotted identifier's String.hashCode() (bc-fips; core bc-java hashes the content octets
     * instead). A block is "." and nine digits (shorter ones cannot collide: with six digits the hash does not wrap around 2^32 and is injective); for each of log2n positions a birthday search finds two blocks with the
     * same String hash, and since every block has the same length the state after a block depends only on that hash,
     * so each choice at each position leaves the whole identifier's hash unchanged.
     */
    public static ASN1ObjectIdentifier[] collidingDottedOIDs(int log2n)
    {
        Random rnd = new Random(2);
        int[][] pairs = new int[log2n][];
        for (int i = 0; i < log2n; i++)
        {
            Map seen = new HashMap();
            for (;;)
            {
                int arc = 100000000 + rnd.nextInt(900000000);
                Integer h = Integers.valueOf(("." + arc).hashCode());
                Integer prev = (Integer)seen.get(h);
                if (prev != null && prev.intValue() != arc)
                {
                    pairs[i] = new int[]{ prev.intValue(), arc };
                    break;
                }
                seen.put(h, Integers.valueOf(arc));
            }
        }

        // built from the DER encoding: the String constructor validates with a regular expression that is very
        // slow on identifiers this long
        ASN1ObjectIdentifier[] oids = new ASN1ObjectIdentifier[1 << log2n];
        for (int x = 0; x < oids.length; x++)
        {
            byte[] body = new byte[1 + 5 * log2n];
            int p = 0;
            body[p++] = 0x2B;
            for (int i = log2n - 1; i >= 0; i--)
            {
                int arc = pairs[i][(x >> i) & 1];
                body[p++] = (byte)(0x80 | ((arc >> 28) & 0x7F));
                body[p++] = (byte)(0x80 | ((arc >> 21) & 0x7F));
                body[p++] = (byte)(0x80 | ((arc >> 14) & 0x7F));
                body[p++] = (byte)(0x80 | ((arc >> 7) & 0x7F));
                body[p++] = (byte)(arc & 0x7F);
            }
            byte[] enc = new byte[2 + body.length];
            enc[0] = 0x06;
            enc[1] = (byte)body.length;
            System.arraycopy(body, 0, enc, 2, body.length);
            oids[x] = ASN1ObjectIdentifier.getInstance(enc);
        }

        return oids;
    }

    /**
     * 2^log2n distinct OIDs under 1.3 whose ASN1ObjectIdentifier.hashCode() values coincide. The hash is a
     * 257-multiplier fold over the content octets from the last to the first, so starting from a common tail each
     * five-octet component position allows a birthday search for two encodings that leave the fold in the same
     * state, after which every choice at every position gives the same hash. (From the sealed bcpkix-jdk18on
     * 1.78+sp2p2 CMSTestUtil.)
     */
    public static ASN1ObjectIdentifier[] collidingOIDs(int log2n)
    {
        byte[] tail = { 0x06, 0x01, 0x04, 0x01, 0x7F };
        int length = 1 + 5 * log2n + tail.length;
        int state = foldHash(length + 1, tail);
        byte[][][] pairs = new byte[log2n][][];
        Random rnd = new Random(1);

        for (int i = 0; i < log2n; i++)
        {
            pairs[i] = collidingPair(state, rnd);
            state = foldHash(state, pairs[i][0]);
        }

        ASN1ObjectIdentifier[] oids = new ASN1ObjectIdentifier[1 << log2n];
        for (int x = 0; x < oids.length; x++)
        {
            byte[] enc = new byte[2 + length];
            enc[0] = 0x06;
            enc[1] = (byte)length;
            enc[2] = 0x2B;
            int p = 3;
            for (int i = log2n - 1; i >= 0; i--)
            {
                System.arraycopy(pairs[i][(x >> i) & 1], 0, enc, p, 5);
                p += 5;
            }
            System.arraycopy(tail, 0, enc, p, tail.length);
            oids[x] = ASN1ObjectIdentifier.getInstance(enc);
        }

        return oids;
    }

    private static int foldHash(int state, byte[] block)
    {
        for (int i = block.length - 1; i >= 0; i--)
        {
            state *= 257;
            state ^= block[i];
        }
        return state;
    }

    private static byte[][] collidingPair(int state, Random rnd)
    {
        Map seen = new HashMap();
        for (;;)
        {
            byte[] b = { (byte)(0x80 | (1 + rnd.nextInt(127))), (byte)(0x80 | rnd.nextInt(128)),
                (byte)(0x80 | rnd.nextInt(128)), (byte)(0x80 | rnd.nextInt(128)), (byte)rnd.nextInt(128) };
            Integer out = Integers.valueOf(foldHash(state, b));
            byte[] prev = (byte[])seen.get(out);
            if (prev != null && !Arrays.areEqual(prev, b))
            {
                return new byte[][]{ prev, b };
            }
            seen.put(out, b);
        }
    }
}
