package org.bouncycastle.est.test;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.est.AttrOrOID;
import org.bouncycastle.asn1.est.CsrAttrs;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.est.CSRAttributesResponse;
import org.bouncycastle.test.SealGrowth;
import org.junit.Assert;
import org.junit.Test;

/**
 * SEAL-2026-EJ5WT, the pkix half: CSRAttributesResponse indexed its requirements in a HashMap keyed on
 * ASN1ObjectIdentifier, so a response whose OIDs all share one hash code was indexed in quadratic time as soon as
 * it was parsed. Ported from the sealed bcpkix-jdk18on 1.78+sp2p2 ESTParsingTest#testCollidingRequirementsStayLinear
 * as a growth-ratio check (8x the OIDs must cost under 24x).
 */
public class SealESTCsrAttrsCollisionTest
{
    private static byte[] collidingCsrAttrs(ASN1ObjectIdentifier[] oids, int n)
        throws Exception
    {
        // plain OIDs and attributes alternate: the index holds both under their OID
        AttrOrOID[] attrOrOIDs = new AttrOrOID[n];
        for (int i = 0; i != n; i++)
        {
            if ((i & 1) == 0)
            {
                attrOrOIDs[i] = new AttrOrOID(oids[i]);
            }
            else
            {
                attrOrOIDs[i] = new AttrOrOID(new Attribute(oids[i], new DERSet(DERNull.INSTANCE)));
            }
        }

        return new CsrAttrs(attrOrOIDs).getEncoded();
    }

    private static SealGrowth.Timed parsing(final byte[] encoding)
    {
        return new SealGrowth.Timed()
        {
            public void run()
                throws Exception
            {
                new CSRAttributesResponse(encoding);
            }
        };
    }

    @Test
    public void testCollidingRequirementsAreIndexedCorrectly()
        throws Exception
    {
        ASN1ObjectIdentifier[] oids = SealGrowth.collidingDottedOIDs(10);
        int n = oids.length;
        for (int i = 1; i != n; i++)
        {
            Assert.assertEquals(oids[0].hashCode(), oids[i].hashCode());
        }

        CSRAttributesResponse response = new CSRAttributesResponse(collidingCsrAttrs(oids, n));

        Assert.assertEquals(n, response.getRequirements().size());
        Assert.assertTrue(response.getRequirements().contains(oids[n / 2]));
        Assert.assertTrue(response.hasRequirement(oids[0]));
        Assert.assertFalse(response.isAttribute(oids[0]));
        Assert.assertTrue(response.hasRequirement(oids[n - 1]));
        Assert.assertTrue(response.isAttribute(oids[n - 1]));
        Assert.assertFalse(response.hasRequirement(PKCSObjectIdentifiers.pkcs_9_at_challengePassword));
        Assert.assertFalse(response.isAttribute(PKCSObjectIdentifiers.pkcs_9_at_challengePassword));
    }

    @Test
    public void testCollidingRequirementsStayLinear()
        throws Exception
    {
        ASN1ObjectIdentifier[] small = SealGrowth.collidingDottedOIDs(11);
        ASN1ObjectIdentifier[] large = SealGrowth.collidingDottedOIDs(14);

        SealGrowth.assertLinearGrowth("CSRAttributesResponse", parsing(collidingCsrAttrs(small, small.length)),
            parsing(collidingCsrAttrs(large, large.length)));
    }
}
