# Reporting a security problem

Most useful to report:

- text in a skill, a reference or a query file that would make an agent or a
  SIEM do something its reader did not ask for;
- a way to get a Splunk token or password out of
  `splunk-data-dictionary-builder`, or the API key out of a workflow;
- a way to run code in this repository's workflows, or past
  [the check on files an agent or editor runs unasked](README.md#security).

How to report one:

1. Open the repository on GitHub and its **Security and quality** tab. If there
   is a **Report a vulnerability** button, use it: the report goes to the
   maintainer and is not public.
2. If there is no such button, private reporting is turned off. Open an issue
   that says only that you have a security problem to report and asks where to
   send it. Put no detail in it: issues here are public.

A wrong query, a stale link or a detection that misses is not a security
problem of this kind. Open an ordinary issue for it, with the detail.

Fixes go to `main`. There are no releases and no older version is kept up to
date, so say which commit you read.
