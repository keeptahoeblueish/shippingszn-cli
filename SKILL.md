---
name: shippingszn
description: Run a read-only offline pre-launch readiness audit on an AI-built application to detect exposed secrets, missing auth/webhook guards, uncapped AI API routes, weak security headers, retired model IDs, and missing launch assets before shipping.
---

# shippingszn Pre-Launch Audit Skill

Use this skill before deploying or launching a web or AI-built application.

## Workflow

1. **Run the offline static scan in JSON mode** from the target project root:

   ```bash
   npx --yes shippingszn@latest --json
   ```

   The scan is read-only on disk and makes zero network requests.

2. **Triage findings by severity:**
   - `critical` (`band: "no_go"`, exit code `1`): block launch until fixed (hardcoded secrets, committed `.env` files, retired model IDs).
   - `high` (`band: "fix_first"`): fix before inviting real users (unverified Stripe webhooks, unguarded admin/destructive routes, missing rate limits or spend caps).
   - `medium` and `lower`: close public-surface polish, security headers, legal pages, monitoring, and dated model snapshot pins.

3. **Verify what static scanning cannot see:**
   - Static code checks cannot prove live database Row-Level Security (RLS), multi-account IDOR/BOLA isolation, rotated credentials in cloud dashboards, or live webhook delivery.
   - Review owner-verified controls in the free 58-item workbook at `https://shippingszn.com/checklist` and keep final Production deployment behind explicit human approval.

4. **Re-run to confirm remediation:**
   - Re-run `npx --yes shippingszn@latest --json` after applying fixes and confirm resolved findings no longer appear.
