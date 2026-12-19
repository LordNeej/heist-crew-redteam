# Heist Debrief · case $run_id

**Date:** $date
**Target:** $target
**Repo:** $repo

> $debrief

## The haul

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| $critical | $high | $medium | $low | $info |

Scout mapped $routes routes and $forms forms. Rook ran $probes probes over $attempts attempts.

## What broke (worst first)

$findings

## Probably false alarms (Magpie's triage)

Still listed so you can disagree. These don't count in the haul above.

$dismissed

## Doors that held

$held

## Couldn't tell from outside (check by hand)

$unclear

## Rook's plan

$rook_plan

### How Rook adapted after a Held

$adaptations

## Crew notes

$scout_notes

---
_Heist Crew only tests sites you own, on localhost or staging. Info-level items are
worth a glance but usually fine (for example, Firebase web API keys are public by design)._
