---
name: tag-auditor
description: Audits a target website's live MarTech, Adobe Analytics (AppMeasurement), AEP Web SDK, Customer Journey Analytics (CJA), Tag Management System (Adobe Launch/Tags, GTM, Tealium), Data Layer, and Consent Management implementation using a deterministic Node.js inspector.
---

# Adobe & Enterprise MarTech Tag Auditor

Use this skill whenever you need to inspect a website's analytics, tag management, data layer, or consent architecture.

## Execution Rules
1. **DO NOT write a new crawler or scraper script.** Always execute the bundled script at `scripts/audit.mjs`.
2. Run the audit against the target URL using:
   ```bash
   node scripts/audit.mjs "<TARGET_URL>" --browser
