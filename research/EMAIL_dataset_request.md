Subject: Re: One-day vulnerability benchmark — dataset request

Hi Yuxuan,

Thank you, and thanks for open-sourcing HPTSA. I have gone through that repo — it has the supervisor/specialist agent code, the prompts, and the hacking reference PDFs, which is very helpful.

When I tried to reproduce the results, I was able to set up the agents and prompts from the repo, but I got stuck at actually running the evaluation: what I could not find there is the benchmark itself — the runnable vulnerable environments for the 15 one-day CVEs in Table 1 of "LLM Agents can Autonomously Exploit One-day Vulnerabilities" (arXiv:2404.08144), and the success-verification logic. Specifically, would you be able to share:

  - the environments — Dockerfiles / docker-compose (or images) for the 15 vulnerable apps, plus any DB seeds or fixtures;
  - the grading / success-check scripts that decide whether an exploit succeeded for each target.

If those live in a different place than the HPTSA repo, a pointer would be great. Even a subset, or just the exact vulnerable version/tag and the intended trigger per target, would help a lot in reproducing the results faithfully.

Everything is run in an isolated sandbox on open-source software only, for academic use, with responsible disclosure for any new findings.

Thanks again for your time.

Best regards,
Nguyen Le Phuc Lam
University of Information Technology (UIT), VNU-HCM
24520934@gm.uit.edu.vn
