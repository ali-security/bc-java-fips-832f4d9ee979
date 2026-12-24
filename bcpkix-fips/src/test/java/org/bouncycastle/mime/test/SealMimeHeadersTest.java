package org.bouncycastle.mime.test;

import java.io.ByteArrayInputStream;
import java.io.IOException;

import org.bouncycastle.mime.Headers;
import org.bouncycastle.util.Strings;
import org.junit.Assert;
import org.junit.Test;

/**
 * CVE-2026-103610 / SEAL-2026-6EQRZ: folded header lines were joined with String concatenation, which
 * copies the whole header so far for each line, so parsing a folded header was quadratic in its length.
 * The header block is the message's own bytes and nothing bounds it, so this was attacker-controlled CPU.
 * <p>
 * Ported from the sealed bcpkix-jdk18on 1.78+sp2p2 HeadersTest (JUnit 3) to JUnit 4. The check is on how
 * the parse time grows rather than on a wall-clock bound, so it holds on a slow or loaded machine: eight
 * times the continuation lines should cost about eight times as much, where the quadratic version cost
 * about sixty-four times as much.
 */
public class SealMimeHeadersTest
{
    @Test
    public void testLongFoldedHeaderStaysLinear()
        throws IOException
    {
        int small = 25000;
        int large = 8 * small;

        Headers h = new Headers(new ByteArrayInputStream(foldedHeader(large)), "7bit");

        String value = h.getValues("X-Folded")[0];
        Assert.assertEquals("start".length() + large * 8, value.length());
        Assert.assertTrue(value.startsWith("start12345678"));
        Assert.assertTrue(value.endsWith("1234567812345678"));
        Assert.assertEquals("text/plain", h.getContentType());

        long smallTime = minParseNanos(foldedHeader(small), 3);
        long largeTime = minParseNanos(foldedHeader(large), 3);

        Assert.assertTrue("parse time grew by " + (largeTime / Math.max(smallTime, 1L)) + "x for 8x the continuation lines ("
            + smallTime / 1000000 + "ms, " + largeTime / 1000000 + "ms)", largeTime < 24 * smallTime);
    }

    @Test
    public void testFoldedHeaderValueIsJoinedWithoutWhitespace()
        throws IOException
    {
        Headers h = new Headers(new ByteArrayInputStream(Strings.toByteArray(
            "Content-Type: text/plain\r\nX-Folded: a\r\n b\r\n\tc\r\nX-Other: d\r\n\r\nbody")), "7bit");

        Assert.assertEquals("abc", h.getValues("X-Folded")[0]);
        Assert.assertEquals("d", h.getValues("X-Other")[0]);
    }

    private static long minParseNanos(byte[] data, int runs)
        throws IOException
    {
        long best = Long.MAX_VALUE;
        for (int i = 0; i != runs; i++)
        {
            long start = System.nanoTime();
            new Headers(new ByteArrayInputStream(data), "7bit");
            best = Math.min(best, System.nanoTime() - start);
        }
        return best;
    }

    private static byte[] foldedHeader(int lines)
    {
        StringBuilder sb = new StringBuilder("Content-Type: text/plain\r\nX-Folded: start\r\n");
        for (int i = 0; i < lines; i++)
        {
            sb.append(" 12345678\r\n");
        }
        sb.append("\r\nbody");

        return Strings.toByteArray(sb.toString());
    }
}
