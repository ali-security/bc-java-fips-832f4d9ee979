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
        { "CertPathReviewer.ncExtError.text", "Name constraint checking error. Could not read the name constraints extension of the certificate." }
    };

    protected Object[][] getContents()
    {
        return CONTENTS;
    }
}
