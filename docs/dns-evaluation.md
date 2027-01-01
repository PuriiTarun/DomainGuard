# Measuring DNS task completion

Use this protocol for a separate, supervised usability exercise. Page views cannot establish whether DNS checks finished. No study has run yet.

## Before recruitment

Obtain approval for the study, participant information and withdrawal process. Use one fixed build with analytics and hosted scanning off. Use an isolated browser test harness with outbound traffic blocked. Supply synthetic resolver replies locally and return unavailable for the website capability request. Verify that no traffic reaches Google, Vercel, Redis or a real domain. Use a fresh temporary browser profile for each session. Disable recordings, saved reports and telemetry.

Choose a sample size and time limit before starting, for example 10 volunteers and 90 seconds per task. Explain the purpose, optional participation, aggregate portfolio use and the point at which anonymous totals can no longer be separated. Obtain affirmative agreement before each session. Keep no names, addresses, typed input, timestamps or screenshots.

## Tasks and scoring

1. Ask each volunteer to check example.com and find the DNS report using the normal form. Supply valid fixed answers with at least one address and a mix of present and missing records.
2. Ask them to paste a supplied example.org URL with a synthetic query and fragment and identify the hostname shown. Use the same successful resolver conditions. Alternate task order between sessions.
3. Separately simulate a resolver timeout for one record. Ask whether the volunteer can tell that some results are incomplete. Report this recovery exercise separately from the two normal tasks.

Start timing when the task is presented. Allow retries inside the time limit, counting one outcome per assigned task. Observe the rendered report and inspect only the returned DNS report status in the local harness before any website merge. A complete report requires the expected hostname, a visible live DNS result and status `complete`. A negative finding is compatible with completion. Classify other outcomes as incomplete report, error, or abandoned/timed out. Record interpretation accuracy separately. Do not count demo reports, clicks or individual resolver requests as completions.

Discard a withdrawing volunteer's entire session before pooling. Tally only aggregate outcomes by task, participating volunteers and excluded sessions. Destroy temporary notes and profiles after verification. Preserve only approved aggregate totals for the agreed reporting period. Do not publish small subgroups.

Report completed normal tasks divided by all assigned normal tasks in retained sessions, including errors and abandonments. State the sample size, task count, deadline, retries policy and simulated DNS conditions. For example, “In a supervised evaluation with simulated DNS responses, N participants completed X of Y assigned assessments.” This measures usability under controlled conditions. It cannot establish public adoption, live resolver reliability or unique visitor counts.
