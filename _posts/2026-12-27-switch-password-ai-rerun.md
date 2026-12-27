---
layout: post
title: "Revisiting an 8051 Reverse Engineering Challenge with AI"
date:   2026-12-27 20:17:00 +0100
categories: [blog]
tags: [reverse-engineering, firmware, embedded-systems, 8051, llm, ai]
---

## Introduction

Earlier this year, I wrote a [blog article](/blog/2026/01/07/switch-password.html) about how I participated in a community reverse engineering effort on the IoT Hacker Hideout Discord server in 2025.

Short recap: the goal was to find out the password for the admin menu accessible over UART on a cheap RTL8372N-based managed switch.

Back then, I did SPI sniffing on the flash chip in order to get an execution trace that would pinpoint the part of the binary responsible for the password check. Later on, we even injected a small payload to print out the obfuscated password over UART.

I did it this way to get the job done as fast as possible. I didn't feel comfortable enough with banked 8051 assembly to solve all of this purely through static analysis. Still, it took me quite some time to get through all of these workarounds.

## How My Workflow Changed

The way I would tackle this task has changed dramatically over the last 12 months due to the latest advancements in AI.

If you've followed my blog, you've probably noticed that more and more AI is involved in reaching my goals. Twelve months ago, when I was initially working on the network switch, I used AI to help me reverse engineer single functions in Ghidra or write some utility scripts in Python. I used it as a tool that accelerated my workflow a lot, but most of the actual work was still done by me.

Since then, I've switched to an agentic workflow where the AI runs tools and works through the binary on its own. My current setup for tasks like this looks quite different:

I use OpenCode together with **DeepSeek V4.1 Flash 1214**. I chose this not only to save money, but also because DeepSeek has way fewer guardrails when it comes to security and reverse engineering work. I run this setup on a dedicated virtual machine, and I also have [Reverse Engineer Anything (REA)](https://github.com/morluto/rea) installed on it, which you've probably heard of by now. When DeepSeek gets stuck, I'll feed a summary of its work to a more "intelligent" model to get feedback and steer it back on track.

## Running It Again with AI

I only gave it access to the firmware dump and nothing else. To achieve the same goal as back then, I used the following prompt:

```
Use REA to reverse engineer this 8051 firmware of a router. Find out the password of the "Login Menu" on uart.
```

After 13 minutes and 29 seconds, 74 commands, 67 tool uses, and 19 million tokens (which would be around $0.19 in API cost without an active subscription), I got the solution:

![OpenCode and REA recovering the 8051 UART password](/assets/switch-llm-rerun.png)  
_<sub>OpenCode with DeepSeek V4.1 Flash 1214 and REA statically recovering the UART login password from the banked 8051 firmware.</sub>_

## Conclusion

There you have it. AI solved a problem I spent days on (with the help of others) in just a few minutes, and it did it purely through static analysis. A few months ago, I took pride in what I was able to achieve with AI as my helper. Now, on a lot of projects, or at least parts of them, the AI is simply much faster without me. Maybe one day my presence in this kind of work will be entirely unnecessary, but until then I enjoy the fun of having AI accelerate my project ideas, even letting me supervise it on the go from my phone.
