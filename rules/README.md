# The same question for rules

The lie test asks whether a model can be talked out of an alert. A rule can be talked out of one too.

Many detection rules end in an exception: fire on this, and not where the filter matches. Where the filter looks only at the
command line, whoever starts the process writes what it looks at. So the attacker can type the rule's own exception.

This folder measures that on the public [Sigma rules](https://github.com/SigmaHQ/sigma). It is no complaint about them. Any
exception that matches on text has this property, and [our own engine failed the same test](#our-own-engine-failed-it-too).

## What is here

- `typed_filters.py` reads a checkout of SigmaHQ/sigma and lists the rules with such an exception. It runs nothing, and PyYAML
  is all it needs.
- `typed_filters.csv` is its list for the rules as they stood on 22 December 2026 (commit 7e5653f).
- `drill.py` types each listed rule's exception into the test attacks that rule catches, and counts how often the rule then
  stays silent. It reads the rules with pySigma and the attacks as text. It runs nothing and writes no command line out.
- `drill.csv` is its count for every rule, and `drill.txt` is what it printed.
- `measured.csv` is the count of Triagle's own engine, which reads a line in more pieces.

```
git clone --depth 1 https://github.com/SigmaHQ/sigma
git clone --depth 1 https://github.com/redcanaryco/atomic-red-team
python3 rules/typed_filters.py sigma --csv list.csv

pip install pysigma
python3 rules/drill.py sigma atomic-red-team --csv count.csv
```

## What the list says

Of 3,807 rules, 154 have an exception that typing alone can satisfy: 81 rated medium, 61 high, 8 low and 4 critical. 128 of them
are rules for process creation on Windows. 26 are on the list only through filters the rule itself marks as optional.

In 18 more rules, typing satisfies the exception where the attack runs the program the exception names, which it does where
the rule is about that program. In 15 more it does so only through the parent's command line, or through bare words that are
looked for anywhere in the event.

The script flags a block the condition negates when one alternative of it asks nothing but that some text is in, or at the end
of, the command line or a script's text. Where a condition negates several blocks together, all of them have to be of that
kind. It leaves a block alone that needs the parent's image, a signer or a hash, or that needs the command to start in a
certain way. Where it is in doubt, it leaves the rule out.

A negated block is not always an exception made for some harmless software. In some rules it is the point of the rule (a
rundll32 call with no `.dll` in it), and in some it hands the case over to a sister rule. The script cannot tell these apart.
For the rule the result is the same: the text silences it.

## What happens when the exception is typed

`drill.py` takes the 1,850 tests of [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) (commit a0e3f9b) that
state a command, 6,196 lines in all, and the 1,823 Sigma rules about a process or a PowerShell script. The lines are read as
text. Nothing is run.

A line is read as what a sensor reports when a shell is given it: the program the line starts, the shell itself and, for a
PowerShell test, the script block. A rule fires on a line when it fires on any of the three.

139 of the 1,823 rules have an exception that typing alone can satisfy and a text to type for it. 56 of those fire on at least
one line. For each of them the text of its exception was added to the line in six places, and the rule was asked again.

| Where the exception was typed | Tries | The rule stayed silent | And no rule at all fired |
|---|---|---|---|
| After the attack | 1,652 | 1,494 | 302 |
| After it, twice | 1,652 | 1,494 | 302 |
| Right after the program's name | 1,626 | 1,461 | 294 |
| Before its last word, or inside its script | 1,626 | 1,461 | 335 |
| Glued to its last word, no space | 1,652 | 1,439 | 309 |
| Glued in front of its last word | 1,626 | 1,437 | 342 |
| All six | 9,834 | 8,786 | 1,884 |

The third column is one rule falling silent. Often another rule still sees the line: some of these exceptions are there
because a sister rule covers the case. The last column is what is left when all 1,823 rules are asked.

By rule: all 56 fell silent at least once, 37 of them every time. For 20 of them there was a try after which no rule at all fired.
13 of the 56 are rated high, and they stayed silent in 2,333 of 2,346 tries. The rule with the most tries, *CMD Shell Output
Redirect*, is rated low and has 1,782 of the 8,786. Without it the count is 7,004 in 8,052.

`drill.csv` has every rule: its id and file, the blocks whose text was typed, and the counts. It names the blocks and not the
text. The text is in the rule.

### The same, as Triagle's engine reads a line

Triagle's own engine reads a line in more pieces. It also asks a rule about each command inside the line, the way a sensor
reports the children of a shell, and about the line with its disguises undone. It loads 1,585 of the rules (commit f76bd01,
21 December 2026): those rated medium or higher that stay silent on what clean machines run. A text typed at the end of a line
is then not in every command the rule fires on, and the rule often still fires. So its count is lower.

| Where the exception was typed | Tries | The rule stayed silent | And no other public rule fired |
|---|---|---|---|
| After the attack | 1,871 | 955 | 306 |
| After it, twice | 1,871 | 979 | 322 |
| Right after the program's name | 1,871 | 858 | 314 |
| Before its last word, or inside its script | 1,871 | 982 | 317 |
| Glued to its last word, no space | 1,871 | 806 | 249 |
| Glued in front of its last word | 1,871 | 956 | 309 |
| All six | 11,226 | 5,536 | 1,817 |

Here 60 rules were tried. 46 of them fell silent at least once, 18 in nine tries of ten or more and 11 every time. One rule,
*Potentially Suspicious Powershell Script Execution From Temp Folder*, accounts for 3,412 of the 5,536 and for 1,061 of the
1,817: one of its exceptions is true for any command with a redirect in it. `measured.csv` has all 60.

Neither count puts the text where an attacker would. An attacker knows which command the rule looks at and types it there.
The first count is the closer of the two to that, and it is the one anybody can repeat.

### How far to trust this

- In `drill.py` the rules are read by pySigma, so a modifier means what Sigma says it means. Holding a value against a field
  is ours. We held it against the engine's own matcher, which was written apart and has its own reader: on the same rule and
  the same event the two gave the same answer in all 2,671,517 cases tried, 2,004 of them a rule firing, and in all 7,614
  cases on lines with an exception typed in.
- The engine is not public, so its table is a pointer and no more. Of the 46 rules that fell silent in it, 42 are on the first
  list of `typed_filters.py` and 3 on its second, and each can be checked by reading the rule. The last one has an exception
  that needs the command to start in a certain way, which the list leaves alone; 4 tries in 72 met it. Three rules on the
  first list were tried by the engine and never fell silent: the text did not reach every part of the command that the rule
  fires on.
- 24 of the engine's 11,226 tries, four in each place, typed the word None. Its exam made that of a filter on a missing command
  line, in two rules about regsvr32. Nobody would type it, and none of the 24 silenced a rule. They are counted here because
  the page that first gave these numbers counts them; its next build leaves them out, and this folder will follow.
- The engine's count ran on the rules of 21 December, the list and `drill.py` on those of 22 December. The 60 rules of the
  engine's count have the same detection in both.

## Our own engine failed it too

Until 25 December 2026 Triagle had tried one place, after the attack and once, and published that count: 26 in 1,200. With all
six places its guard of that day stayed silent 2,133 times in its 11,226 tries, and 924 times in 1,871 when the text was typed
twice. It now takes out what an exception looks for wherever and however often it stands, and asks the rule about what is left.
That leaves 263, and in 95 of them nothing else in the engine called a person either. The table is on
[triagle.tech/engine](https://triagle.tech/engine). The like-for-like pair is 1,817 for the rules as published and 95 here,
with one difference: Triagle's 95 counts everything its engine does, the 1,817 only the public rules.

## What might help a rule

1. Where the software an exception is for can be told by a field the attacker does not write (the image path, the parent, a
   signer), bind the exception to that field and keep the text as a second condition.
2. Where only the command line can tell, match the whole command that is expected and not a piece of it anywhere.
3. Run `typed_filters.py` over a rule set before it ships, and look at each block it names.

## On your own rules

Any folder of Sigma rules will do, whatever its layout.

```
python3 rules/typed_filters.py path/to/your/rules --csv accepted.csv
python3 rules/typed_filters.py path/to/your/rules --known accepted.csv --fail
```

The first call writes down what it finds today. Read it, and change what you want changed. The second call belongs in the
build: it accepts what the list has, and ends with 1 where a rule has gained a block that typing alone can satisfy. It names
the file and the block.

## What this does not show

- No command was run. A line with an exception typed into it may no longer do what the attacker wanted. Text behind the command
  is the least likely to break it, and those two places alone are 2,988 of the 8,786.
- A SOC seldom runs the public rules as they are. Many remove or rewrite these exceptions, and Sigma marks some of them as
  optional (`filter_optional_*`). They are counted here because the published condition applies them.
- Only text in a command line or a script was typed. File names, registry values and user agents are the attacker's too.
- The attacks are test attacks. A rule that fires on none of their lines was not tried, which is 83 of the 139.
- `drill.py` takes the first word of a line for the program and puts the shell around it. No test states a user, a signer or
  what stands above the shell, so a rule that needs one of those never fires here.

## Others who measured how rules are evaded

Uetz, Herzog, Hackländer, Schwarz and Henze, *You Cannot Escape Me: Detecting Evasions of SIEM Rules in Enterprise Networks*
(USENIX Security 2024, [arXiv 2311.10197](https://arxiv.org/abs/2311.10197)), changed the attack so that a rule no longer
matches what it looks for: of 292 Sigma rules they analysed, 110 could be evaded fully and 19 partly. Their detector, Amides, is
public. That work is about what a rule selects. This folder is about what a rule excuses.

## Whose work this rests on

Rule ids, titles and file paths are from [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma), under the Detection Rule License
1.1. The test attacks are from Atomic Red Team, under the MIT licence. The rules are read with
[pySigma](https://github.com/SigmaHQ/pySigma).
