---
layout: post
title: "Dismissing Android Ads Automatically with uiautomator2"
date:   2026-12-20 12:00:00 +0100
categories: [blog]
tags: [android, automation, python, uiautomator2, adb, open-source]
---

## Introduction

Over the last year I did quite a few side projects around Android phone automation. For one of them I ran into interstitial ads. As a heavy ad blocker user, I find these ads straight out of hell: they force you to watch 10 to 90 seconds of video and press buttons at different locations just to get you to "interact" with the ad, hoping you misclick and the Play Store or some website opens. And many of these ads are for really bad products like weight-loss pills, get-rich-quick schemes, or online casinos.

Blocking regular interstitial ads at the DNS level is easy, but rewarded video ads are tricky: the whole point is that the ad has to play before you get the reward, so blocking the request just breaks the feature. What you actually want is to let the ad play and automatically tap the close or skip button once it appears.

There are a few frameworks for Android automation out there, but I prefer to drive my phone automations from a computer using ADB, since it makes it easier to manage a whole lot of devices and also run them remotely.

So I wrote [`ad-handler`](https://github.com/zuernerd/ad-handler), a small Python library built on top of [uiautomator2](https://github.com/openatx/uiautomator2) that does exactly that over plain ADB, with no root and no on-device accessibility service required. Since I'm done with the project I used it for, I decided to open-source it.

## The Tool

The idea is simple: run a reactive loop on the PC while the ad is on screen. Each tick grabs a single `dump_hierarchy()` snapshot and looks for a way out:

1. If the ad opened the Play Store or a browser, press `back` until the host app is in front again.
2. If the host app's own view is visible, the ad is gone. Done.
3. Look for known close/skip buttons in the XML: `resource-id`, `text`, and `content-desc` patterns collected from Mintegral, Liftoff, Unity, SuperSonic/ironSource, Digital Turbine, Moloco, InMobi, AppLovin, and others.
4. If the screen stays static with no recognizable button, fall back to screen-relative corner heuristics (a small X or skip control in the top corners) and, eventually, Android `back` and blind corner taps.

The whole thing is resolution-independent because every threshold is a percentage of the screen size, and it only takes one XML dump per tick instead of a chain of separate ADB queries. Different ad formats and networks are implemented in layers: generic interstitial and rewarded-video behavior is covered by the shared close/skip patterns and corner heuristics, while network-specific quirks like AppLovin's Google Play prompt (which you have to tap to unlock the end-card X) or Mintegral's skip page get explicit branches.

Anything that needs more than a selector can be implemented as an `AdHandler` subclass, which runs before the built-in rules. If an ad can't be dismissed before the timeout, the library dumps the last XML hierarchy and an action trace to disk, so teaching it a new ad network is mostly a matter of reading the snapshot and adding a selector.

Usage looks like this:

```python
import uiautomator2 as u2
from ad_handler import AdManager

d = u2.connect()
mgr = AdManager(
    d,
    package="com.myapp",
    app_visible=lambda d: d(resourceId="com.myapp:id/main_view").exists(),
)

if mgr.has_ad():
    result = mgr.dismiss()  # 'dismissed' | 'timeout'
```

<video controls playsinline preload="metadata" style="max-width: 100%;" aria-label="Demo of ad-handler dismissing an ad">
  <source src="{{ '/assets/ad-handler-demo.mp4' | relative_url }}" type="video/mp4">
  Your browser does not support embedded video. <a href="{{ '/assets/ad-handler-demo.mp4' | relative_url }}">Download the video.</a>
</video>

_<sub>Demo of ad-handler dismissing an ad. The ad shown is a simulated demo ad based on the behavior of real ads, since no real ads were served in the demo.</sub>_

## Detection & Countermeasures

As for avoiding detection by ad networks, there isn't much in the handler that hides the fact that it's automation: really just randomized tap jitter and short randomized delays. Ad networks are still able to detect this kind of automation, and these features only circumvent the most basic bot-detection signals. The honest truth is that ad networks just don't seem to care too much about this, especially at a small scale. Without trying to imply anything: they still get paid for every ad they show, and during my time working on this I noticed that some particular ads were shown non-stop. People I talked to in the industry told me that sometimes marketing teams just want proof they did their work, so they pump their leftover budget into ads just to get the impressions and have the statistics to show for it.

## Caveats

This is a framework, not a plug-and-play product. A good chunk of the code is AI-generated, and ad networks change their layouts all the time, so expect to add patterns yourself. It also only reacts once the skip/close UI appears, so it can't skip a rewarded video before its timer runs out. And depending on the app and network, automating ad interaction may violate their terms of service, so keep that in mind.

## Conclusion

If you already drive Android devices from Python, `ad-handler` is a small building block for getting past ads without touching root or accessibility settings. The code, examples, and the pattern list are on GitHub:

[github.com/zuernerd/ad-handler](https://github.com/zuernerd/ad-handler)
