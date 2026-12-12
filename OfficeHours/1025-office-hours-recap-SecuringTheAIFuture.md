# Securing the AI Future

BEAR WG Community Office Hour - 10-23-2025

[Watch the recording](https://www.youtube.com/watch?v=05MiOqrgCvk)

## Summary

This Community Office Hours session was about using AI safely when writing software. The guest introduced the new free course [Secure AI/ML-Driven Software Development (LFEL1012)](https://training.linuxfoundation.org/express-learning/secure-ai-ml-driven-software-development-lfel1012/), put it in the context of the OpenSSF AI/ML Security Working Group's other work, shared practical tips, and answered questions.

## Topics Discussed

1. **The OpenSSF AI/ML Security Working Group** ([10:30](https://www.youtube.com/watch?v=05MiOqrgCvk&t=630s)): Its work falls into two groups. "Security for AI" covers building and using AI systems securely, for example model signing, the new SAFE MCP SIG and an MLSecOps white paper. "AI for security" covers using AI to build secure software, including the new course, the [Security-Focused Guide for AI Code Assistant Instructions](https://best.openssf.org/Security-Focused-Guide-for-AI-Code-Assistant-Instructions), and the Cyber Reasoning System SIG.
2. **Why AI is now the normal case** ([12:01](https://www.youtube.com/watch?v=05MiOqrgCvk&t=721s)): Surveys from 2025 show most developers use AI tools daily, though few say they highly trust them. The reason is productivity. Studies of real developers found gains of around 20% on existing codebases, smaller gains in niche languages with little training data, and a lot of generated code that has to be reworked. AI assists people. It does not replace them.
3. **Weaknesses and risks** ([16:31](https://www.youtube.com/watch?v=05MiOqrgCvk&t=991s)): LLM-based tools are gullible, have limited context and hallucinate. The biggest worry is the "[lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)": a system that reads untrusted content, can access private data, and can communicate externally. The course looks at two risks: an AI assistant doing damage in the development environment, such as leaking secrets, and AI generating insecure code.
4. **What the course covers** ([18:47](https://www.youtube.com/watch?v=05MiOqrgCvk&t=1127s)): It is a free, one-hour online course. It starts with key AI concepts, so no AI background is needed, then covers the risks of AI assistants, best practices for using them securely, writing more secure code with AI, and reviewing changes.
5. **Tips for working with AI assistants** ([20:16](https://www.youtube.com/watch?v=05MiOqrgCvk&t=1216s)): Give clear, detailed instructions, and don't state things you aren't sure of, because the AI will usually believe you. Work in small steps and review each one. Ask it to review its own proposal, to make a plan, and to list options with pros and cons. Don't take its confidence as a sign that it is right. Write and review tests first, and push for simple code that reuses existing libraries.
6. **Q&A: why "you are a security expert" doesn't help** ([24:46](https://www.youtube.com/watch?v=05MiOqrgCvk&t=1486s)): Research shows this trick improves answers in many fields, but not for security. The guest's guess is that the training data makes it hard for models to tell real security experts apart from others. Models are also trained on a lot of insecure code. One 2025 study found generated functions were insecure 45% of the time, and that rate hasn't improved even as the code has become more functional ([28:30](https://www.youtube.com/watch?v=05MiOqrgCvk&t=1710s)).
7. **Q&A: using the guide's instructions** ([38:15](https://www.youtube.com/watch?v=05MiOqrgCvk&t=2295s)): The guide has a long list of instructions you could copy into a prompt, but it advises against pasting all of them. When told about every possible threat, the AI wrote complicated code that defended against problems that couldn't occur, and sometimes code that didn't work. It is better to choose the instructions that fit what you are doing at that moment.

## Learnings Observed

Developers can treat AI as an assistant, not a replacement. "The brain must stay engaged": you still need to know what matters for security in your situation and tell the AI ([40:31](https://www.youtube.com/watch?v=05MiOqrgCvk&t=2431s)).

Everyone is still learning what these tools are good and bad at. The guest suggested taking the course, looking at other courses, and picking up tips from people who have already learned them ([33:01](https://www.youtube.com/watch?v=05MiOqrgCvk&t=1981s)).

Visit OpenSSF BEAR Working Group

- **Get Involved:** Find the Slack channel and meeting invites on the [OpenSSF Get Involved page](https://openssf.org/getinvolved/).
- **Community Office Hours:** Watch past sessions on our [YouTube Playlist](https://youtube.com/playlist?list=PLVl2hFL_zAh-5YC3PnIbc14KDEYsgLYBs).
- **GitHub Repo:** Want to contribute? Check out our [GitHub Repo](https://github.com/ossf/wg-bear).
