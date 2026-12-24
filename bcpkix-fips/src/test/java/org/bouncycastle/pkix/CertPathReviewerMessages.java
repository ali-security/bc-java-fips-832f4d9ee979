package org.bouncycastle.pkix;

import java.util.ListResourceBundle;

/**
 * Test-only stand-in for the org.bouncycastle.pkix.CertPathReviewerMessages resource bundle, which
 * this distribution's jar does not ship. PKIXCertPathReviewer resolves the text of an error when it
 * raises a CertPathReviewerException, so the name-constraint entries it can raise are provided here
 * for tests that drive the reviewer.
 */
public class CertPathReviewerMessages
    extends ListResourceBundle
{
    private static final Object[][] CONTENTS = new Object[][]{
        { "CertPathReviewer.ncSubjectNameError.text", "Name constraint checking error. Could not extract the subject name {0} of the certificate." },
        { "CertPathReviewer.notPermittedDN.text", "Name constraint error: the certificate subject {0} is not in a permitted subtree." },
        { "CertPathReviewer.excludedDN.text", "Name constraint error: the certificate subject {0} is in an excluded subtree." },
        { "CertPathReviewer.subjAltNameExtError.text", "Name constraint checking error. Could not read the subject alternative names extension of the certificate." },
        { "CertPathReviewer.notPermittedEmail.text", "Name constraint error: the certificate contains the name {0}, which is not permitted or is excluded." },
        { "CertPathReviewer.ncExtError.text", "Name constraint checking error. Could not read the name constraints extension of the certificate." },
        // CRL reason code names, which the reviewer looks up when it reports a revocation
        { "unspecified", "Unspecified" },
        { "keyCompromise", "Key compromise" },
        { "cACompromise", "CA compromise" },
        { "affiliationChanged", "Affiliation changed" },
        { "superseded", "Superseded" },
        { "cessationOfOperation", "Cessation of operation" },
        { "certificateHold", "Certificate hold" },
        { "removeFromCRL", "Remove from CRL" },
        { "privilegeWithdrawn", "Privilege withdrawn" },
        { "aACompromise", "AA compromise" },
        { "CertPathReviewer.certRevoked.text", "The certificate was revoked at {0}. The reason was {1}." },
        { "CertPathReviewer.crlVerifyFailed.text", "CRL checking failed: CRL signature is invalid." },
        { "CertPathReviewer.loadCrlDistPointError.text", "Error loading the CRL distribution point {0}: {1}" },
        { "CertPathReviewer.noBaseCRL.text", "CRL checking failed: no base CRL found for the delta CRL." },
        { "CertPathReviewer.noValidCrlFound.text", "CRL checking failed: no valid CRL found." },
        { "CertPathReviewer.crlUnsupportedCriticalExt.text", "CRL checking failed: the CRL contains an unsupported critical extension." },
        { "CertPathReviewer.onlineDeltaCRL.text", "The CRL loaded from {0} is a delta CRL, which cannot decide the status of the certificate without its base CRL." }
    };

    protected Object[][] getContents()
    {
        return CONTENTS;
    }
}
