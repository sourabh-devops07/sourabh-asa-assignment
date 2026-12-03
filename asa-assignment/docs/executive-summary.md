# VulnTracker – security review, executive summary

## Where we were, and where we are now

VulnTracker holds the most sensitive list we have: the known, unfixed weaknesses in our own and our customers' systems. Before this review, a person with no account could take over any user's account with a single crafted request, and anyone who signed up for a free account could read every customer's records and every user's password hash. Those are both confirmed. I ran both attacks against the original code. Passwords were also being written in plain text to the logs on every login.

These holes are now closed, each with an automated test so they can't quietly come back. The application now ships in a hardened container, with its secrets held in a secrets manager rather than in the code, and with network rules that only let in the traffic it needs. The new customer-facing feature, time-limited share links, was built with expiry, password lockout and log redaction from the start. Every code change now goes through four automated security checks that block the release if anything serious appears.

In short: before, a customer's data was one request away from anyone. Now, getting to it means beating normal authentication and network controls.

## Top 3 remaining risks

**1. The notification service is still open inside our network.**
Anything that can reach it can subscribe to every scan event, read other teams' subscriptions, and make it call internal systems on its behalf. In a cloud environment that last part can expose server credentials. It isn't fixed yet because it needs a redesign (who is allowed to subscribe, and where it may send data), not a patch. That's about one to two days of work. Until then, the network rules must keep it reachable only by the main application.

**2. Old secrets are still valid until someone rotates them.**
The signing key and other credentials were stored in the source code. They are out of the code now, but anyone who has ever had a copy of that code still has them. Rotation needs whoever owns those systems and can't be done from the code. Until it happens, an attacker holding the old key can still sign in as anyone.

**3. Password guessing is only slowed, not stopped.**
The login page and share links have basic limits at the network edge, but no per-account lockout yet. A determined attacker using leaked passwords from other sites could still get into accounts with weak passwords. Doing this properly needs a shared cache that the current single-server setup doesn't have.

## What I'd do next if this were going to production

1. **This week:** rotate every secret that was in the code, and lock the notification service down to the main app only.
2. **Next two weeks:** move sign-in to the company login system, so we get multi-factor sign-in, central account removal and no passwords stored in this app. Move the data from a single file to a managed, backed-up database.
3. **Ongoing:** keep the four security checks mandatory on every change, add a scan that catches secrets before they're committed, and get an external penetration test before any customer uses share links.
