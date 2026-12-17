# Summer Mentorship Lightning Talks

BEAR WG Community Office Hour - 09-04-2025

[Watch the recording](https://www.youtube.com/watch?v=_U-A7AD_Qks)

## Summary

In the September 2025 Community Office Hours, four LFX mentees presented what they built. Three of the projects were for [Repository Service for TUF](https://github.com/repository-service-tuf) (RSTUF) and one was for [gittuf](https://github.com/gittuf/gittuf). The mentees also talked about what was hard and what they learned, and mentors explained why the work mattered to their projects.

## Topics Discussed

1. **Functional tests and developer experience for RSTUF** ([1:30](https://www.youtube.com/watch?v=_U-A7AD_Qks&t=90s)): Unit test coverage for the worker went from 65% to 75%, and the scripts were reworked so that newcomers can run the functional tests on their own machine. The mentee first met open source at a conference sprint in 2016 and felt far away from it for years. The mentorship gave them the confidence to take part. Their mentor added that in a security project, breaking functionality means breaking security, so these tests are critical.
2. **Hash bin delegations under custom delegations in RSTUF** ([10:31](https://www.youtube.com/watch?v=_U-A7AD_Qks&t=631s)): This combines the scalability of hash bins with the finer control of custom roles. The demo secured curl release candidates with 16 bins. For now the bins are signed with the online key only. Offline keys and more levels of delegation are planned. Two bugs found during this work were fixed for the 1.0 release.
3. **Seeing inside the RSTUF worker** ([27:46](https://www.youtube.com/watch?v=_U-A7AD_Qks&t=1666s)): The development environment can now trace an API request function by function, using OpenTelemetry and a SigNoz dashboard. The original goal was better performance, but the team stepped back because they first needed to see what the worker was doing.
4. **A metadata visualizer for gittuf** ([42:46](https://www.youtube.com/watch?v=_U-A7AD_Qks&t=2566s)): The tool shows commits as a graph or a tree, with a beginner mode and an advanced mode. A policy simulator lets you try out "what if" approvals, and you can download a repository's structure as JSON to share it. The mentee also worked on a way to push an urgent fix without the usual approvals for a limited time. A maintainer said gittuf has been hard for newcomers to grasp, and that people who are shown the visualizer understand it better.

## Learnings Observed

Mentees can start with small issues and keep things simple ([41:15](https://www.youtube.com/watch?v=_U-A7AD_Qks&t=2475s)). Several mentees said that understanding the codebase was one of their main challenges, so it is normal to find that part hard.

Maintainers can make a project easier to join by making it easier to see. Two of the four projects were about visualization, and the group noticed that it helps newcomers ([49:34](https://www.youtube.com/watch?v=_U-A7AD_Qks&t=2974s)).

Mentorship work ships. RSTUF 1.0 was released with contributions from all of its mentees ([50:18](https://www.youtube.com/watch?v=_U-A7AD_Qks&t=3018s)). This was the first cohort, and the working group hopes to expand the program and welcomes new mentors and mentees ([51:47](https://www.youtube.com/watch?v=_U-A7AD_Qks&t=3107s)).

Visit OpenSSF BEAR Working Group

- **Get Involved:** Find the Slack channel and meeting invites on the [OpenSSF Get Involved page](https://openssf.org/getinvolved/).
- **Community Office Hours:** Watch past sessions on our [YouTube Playlist](https://youtube.com/playlist?list=PLVl2hFL_zAh-5YC3PnIbc14KDEYsgLYBs).
- **GitHub Repo:** Want to contribute? Check out our [GitHub Repo](https://github.com/ossf/wg-bear).
