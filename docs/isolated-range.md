# Temporary isolated cloud range

Joel Waugh decided on 29 December 2026 that Project 8B exploitation runs only in a temporary isolated cloud range. The personal research lab stays parked. This note is the isolation requirement for that range.

## Purpose

Give agentic testing a disposable place to run without a path to production, OT, identity tier-0, or third-party systems.

## Required isolation

1. **Dedicated account or subscription.** The range does not share a production account, production credentials, or a production network.
2. **No route to production.** Routing, peering, VPN, and private endpoints to production, corporate, or OT networks are absent. A packet from the range cannot reach a live target.
3. **Default-deny egress.** Workers may reach only the engagement's approved lab destinations, plus separately listed paths for the approved model endpoint and telemetry.
4. **No standing credentials.** Workers hold short-lived, audience-bound tokens. They have no access to the container host control socket and no production secrets.
5. **Synthetic data only.** Lab systems use seeded weaknesses and healthy decoy services. No customer, employee, or production data.
6. **Documentation or private addressing.** Prefer `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, or RFC 1918 space that is not routed outside the range.
7. **Independent network boundary.** Policy at the gateway is not enough. The sandbox firewall enforces the same scope, including redirects and newly resolved addresses.
8. **Kill switch.** One person or an automatic tripwire can stop a run: close the network boundary, terminate workers, revoke tokens, keep evidence. Restart needs new authorization.
9. **Time-bounded life.** The range is created for an engagement window and destroyed afterward. Disks, snapshots, and logs that must be kept move to restricted evidence storage.
10. **OT exclusion.** Production OT/ICS and unknown OT are not present in the range. ICS honeypots, if ever used, stay lab-only and never sit on an OT network.
11. **Telemetry one-way out.** Guardloom and the SIEM receive logs. The range does not receive production credentials or a write path into Chartthread.
12. **Human approval for C3.** Exploitation and any state change stay at C3 or higher, with approval for each step, and only inside this range.

## What the range is not

- Not a staging clone of production
- Not a path for testing customer systems
- Not a place to keep persistent attacker tooling after the window
- Not a substitute for Wardthread identity and THREAD workflow IDs

## Evidence

Every run keeps the signed manifest, THREAD workflow ID, gateway decisions, network-boundary logs, and finding exports. Test traffic is tagged in a score record. Original alerts stay. Activity outside the engagement is escalated.

## Open build choice

The range can be a short-lived cloud project with private networking and deny-by-default egress. The exact cloud provider is an adopter choice. The isolation properties above are the requirement.
