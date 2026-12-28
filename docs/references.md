# References and version checks

Official references consulted for Claude Code project skills/agents and OCI limits on 2026-12-28. Recheck before implementation, especially quota and pricing, which can change.

- Claude Code: https://code.claude.com/docs/en/sub-agents
- Claude Code skills: https://code.claude.com/docs/en/skills
- Claude Code settings/permissions: https://code.claude.com/docs/en/permissions
- OCI Always Free resources: https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm

Further design references (verify versions before adopting):
- https://c4model.com/
- https://attack.mitre.org/
- https://ocsf.io/
- https://owasp.org/www-project-top-ten/
- https://genai.owasp.org/
- https://sigmahq.io/

Checked on 2026-12-28 for the SIEM assessment:
- Existing SIEM: https://github.com/mathieudlre/SIEM
- Pillow advisory: https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9
- Elastic Common Schema: https://www.elastic.co/guide/en/ecs/current/index.html (not opened during this review)
- PostgreSQL versions: https://www.postgresql.org/support/versioning/
