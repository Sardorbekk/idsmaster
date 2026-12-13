# AI-Qalqon explained: transcript

Narration of the video `AI-Qalqon_Explained.mp4` (26:09 minutes). Times are minutes:seconds.

## Chapters

| Time | Chapter |
|---|---|
| 00:00 | Introduction |
| 00:34 | Part 1: The big picture |
| 03:05 | Part 2: From packet to protection |
| 04:48 | Part 3: Teaching a machine |
| 08:28 | Part 4: Two neural networks |
| 13:06 | Part 5: Decide and respond |
| 17:01 | Part 6: Reading the results |
| 21:45 | Part 7: Why it matters |
| 24:30 | Part 8: Limits and recap |
| 25:22 | Recap: five ideas to remember |

## Introduction

Hello, and welcome. In this video we walk through the AI-Qalqon presentation, slide by slide. You do not need to know anything about networks or artificial intelligence. Every idea is explained from zero. By the end, you should be able to explain each slide in your own words.

Here is the plan. The video has eight short parts. First the problem. Then how the system works. Then the proof that it works. And finally, why it is useful.

## Part 1: The big picture

Part one. The big picture.

**Idea: What is a network attack?** (00:38)

Let us start with the basics. A network is simply computers talking to each other. When you open a website, your computer sends small messages to a server, and the server answers.

Most visitors are honest. But some people send messages that are meant to harm. They may try to overload the server, search for weak points, or break in. We call this a network attack.

A defence system stands in front of the server, like a guard at a door. It has two jobs. First, notice the attack. Second, stop it. AI-Qalqon does both jobs automatically. The word Qalqon means shield in Uzbek.

**Slide 1** (01:20)

This is the first slide of the deck. It gives the whole idea in one sentence.

Artificial intelligence that detects network attacks, and stops them automatically.

On the right is the real dashboard of the program. It is online, and you can open it yourself.

**Slide 2** (01:38)

Slide two is the summary. If someone has only one minute, this is the slide to show.

It is built on three verbs. Detect: two neural networks look at the traffic and find attacks.

Decide: the system collects evidence about each sender before it acts. So one mistake does not punish a real user.

Defend: it first slows the sender down, and then blocks it at the firewall.

On the right are four results. Do not worry about them yet. We will meet each number again later.

**Slide 3** (02:13)

Slide three explains why we need this. Older defences have three weaknesses.

First, many tools work with signatures. A signature is like the fingerprint of an attack that was seen before. A new attack has no fingerprint yet, so it passes.

Second, people are slow. If an alert waits for a human, a fast attack is already finished.

Third, small organisations, like schools and libraries, cannot pay for a security team that watches day and night.

The dark box gives proof from our own data.

The test contains 37 kinds of attack, and 17 of them never appear in the training data.

A classic method, called a random forest, finds only 16% of those new attacks. This is the gap that AI-Qalqon tries to close.

## Part 2: From packet to protection

Part two. From packet to protection.

**Slide 4** (03:10)

Slide four is a divider. It opens the first big section of the deck: how it works.

**Idea: Packets, flows and features** (03:16)

Before we look at the pipeline, two new words. Computers do not send a message in one piece. They cut it into small pieces called packets.

All the packets that belong to one conversation are called a flow, or a connection. Think of a phone call. The packets are the words, and the flow is the whole call.

AI-Qalqon does not read the words. It describes each call with 41 facts. For example: how long it lasted, which service was called, how many bytes went each way, and how many errors happened.

These facts are called features. A feature is simply one measured property.

**Slide 5** (03:56)

Now slide five. Every flow goes through the same five steps.

Step one, capture. A sensor listens to the network and groups the packets into flows.

Step two, describe. Each flow is turned into its 41 features.

Step three, detect. Two neural networks study the features, and decide whether the flow looks like an attack.

Step four, score. The alerts are added up for each sender, over the last ten minutes.

Step five, respond. If the score is high enough, the sender is slowed down or blocked.

The bottom row shows where the traffic comes from, and where the decisions go: to the firewall, and to a log file. A firewall is the gate of a network. It can let traffic in, or refuse it.

## Part 3: Teaching a machine

Part three. Teaching a machine.

**Idea: How a machine learns** (04:52)

How can a machine learn to recognise attacks? The same way a student learns: from examples. We show the machine many flows, and for each one we tell it the right answer. That answer is called a label.

After many examples, the machine finds patterns. Then it can guess the label of a flow it has never seen.

**Idea: The textbook and the exam** (05:14)

To check it honestly, we keep some data hidden, like an exam. The machine studies the training set, and is graded on the test set.

AI-Qalqon uses a public data set called NSL-KDD. It has about 126 thousand training flows, and 22 and a half thousand test flows.

**Idea: Five kinds of traffic** (05:35)

Every flow belongs to one of five classes: normal traffic, and four families of attack.

DoS means denial of service. Imagine a crowd blocking the door of a shop, so that real customers cannot enter.

Probe means scanning. A burglar walks around the house, and tries every door and window.

R2L means remote to local. A stranger outside guesses your password to get in.

U2R means user to root. Someone who is already inside steals the master key, and becomes the administrator.

**Slide 6** (06:11)

Slide six is a map of every algorithm in the program. There are six, one for each stage.

Number one prepares the data. Number two classifies flows. Number three finds unusual flows.

Number four joins the two opinions. Number five decides how to respond. And number six protects websites.

The next slides explain them, one at a time.

**Slide 7** (06:38)

Slide seven is algorithm one: preparing the data. A neural network needs clean numbers, so we do four things.

At the top you see the size of the data. You also see that 41 features become 121 inputs. I will explain why in a moment.

First, log scaling. Some counters can be huge.

**Idea: Why we squeeze big numbers** (07:02)

One flow sends 100 bytes. Another sends a million. The giant value would hide everything else.

The logarithm squeezes big numbers. A million becomes about 14, so the network is not blinded by giant values.

**Slide 7** (07:19)

Second, min-max normalisation. Every number is moved into the range from 0 to 1, so all features speak the same language. The limits are learned from the training data only. That keeps the exam honest.

Third, one-hot encoding. Some features are words, not numbers. For example the protocol: TCP, UDP or ICMP.

**Idea: Turning words into numbers** (07:44)

We give each word its own switch. TCP becomes one, zero, zero. UDP becomes zero, one, zero.

Three words for protocol, 70 for service, and 11 for connection state give 84 switches. Together with 37 number features, that makes 121 inputs.

**Slide 7** (08:04)

Fourth, class balancing. Look at the chart. There are 67 thousand normal flows, but only 52 examples of U2R.

With so few examples, the machine would simply ignore that class. So the rare examples are repeated, until there are three thousand of each. It is like a teacher who repeats the rare, difficult exercises more often.

## Part 4: Two neural networks

Part four. The two neural networks.

**Idea: One artificial neuron** (08:33)

First, what is a neural network? Its building block is a neuron. A neuron takes some numbers, multiplies each one by a weight, adds them up, and passes the result on.

A weight says how important an input is. Learning means slowly changing the weights, until the answers are right.

**Idea: Layers of neurons** (08:53)

Many neurons side by side form a layer. Several layers, one after another, form a deep neural network. The first layers notice simple things. Later layers combine them into bigger ideas, such as: this looks like a flood.

**Slide 8** (09:09)

Slide eight shows our classifier. DNN stands for deep neural network.

On the left, the 121 inputs of one flow go in.

Then come three layers, with 256, 128 and 64 neurons. The layers get smaller, so the network must keep only what matters. Three helper words appear in the boxes.

**Idea: Three helpers inside each layer** (09:35)

ReLU is a simple rule: negative numbers become zero, and positive numbers stay.

Batch norm keeps the numbers between layers in a comfortable range. That makes learning faster and more stable.

Dropout switches off some neurons at random during training. That stops the network from learning the examples by heart.

**Slide 8** (09:57)

The last box is softmax.

**Idea: Softmax: the answer as percentages** (10:00)

Softmax turns the result into five percentages that add up to one hundred. For example: 91% DoS, 4% probe, and so on. The class with the highest percentage is the answer.

**Slide 8** (10:14)

Under the diagram, the slide lists the five possible answers once more.

The panel on the right says how the network was trained. It has about 74 thousand adjustable numbers, called parameters.

**Idea: How training works** (10:28)

Training works like this. Guess. Compare with the right answer. Correct the weights a little. And repeat.

Adam is the method that corrects the weights. One pass over all the data is called an epoch.

Early stopping means that we stop when the results on held-out data no longer improve. Here, training takes about 25 seconds.

**Slide 8** (10:52)

The line at the bottom is important. Alone, this network finds 83% of attacks of known kinds, but only 39% of new kinds. It is like a student who learned only the questions from the book. That is why we need a second model.

**Idea: The autoencoder: a copy artist** (11:09)

The second model is called an autoencoder. Here is the idea. Imagine an artist who has practised copying only one kind of picture, thousands of times. Our artist has practised only normal traffic.

Give this artist a normal flow, and the copy is almost perfect. The difference between original and copy is tiny.

Now give the artist something strange: an attack. The artist has never drawn this, so the copy comes out wrong. The difference is big. This difference is called the reconstruction error.

So the rule is simple. A small error means normal. A large error means unusual. The autoencoder never saw a single attack during training. That is exactly why it can notice attacks that nobody has seen before.

**Slide 9** (11:59)

Slide nine shows it. The network has the shape of an hourglass.

The 121 inputs are squeezed through 64 and 32 neurons, down to only 16. This narrow middle is called the bottleneck. Then the network tries to rebuild all 121 values from those 16. It can do that well only for the kind of traffic it knows.

The reconstruction error is the average squared difference between the flow and its copy.

Step one, on the right: it is trained on normal flows only, about 54 thousand of them.

Step two. Where do we draw the line between small and large?

**Idea: Where to draw the line** (12:40)

We take normal flows that were kept aside, and sort them by their error.

We put the line so that 99 out of 100 normal flows stay below it. This is called the 99th percentile, or P99. The line is fixed before the test begins, so there is no cheating.

**Slide 9** (12:58)

Step three. Any flow with an error above the line is flagged as an anomaly, even if its kind of attack is completely new.

## Part 5: Decide and respond

Part five. Decide and respond.

**Idea: Two guards at one door** (13:11)

Now we have two opinions about every flow. How do we join them? Think of two guards at a door. The first guard has a book of wanted posters. He recognises known criminals, and can say their names.

The second guard knows how regular visitors look. He cannot name a criminal, but he notices when someone looks strange.

Together, they miss far less than either one alone.

**Slide 10** (13:37)

Slide ten shows the rule. Read it from top to bottom.

First the classifier looks at the flow. If it sees an attack class, the flow is reported as that attack.

If the classifier says normal, the autoencoder checks. If the error is above the line, the flow is reported as an anomaly: a possible new attack.

Only when both agree is the flow treated as normal.

The panel on the right shows what this teamwork adds. The share of attacks found grows from about 70 to 75%. For new kinds of attack, it grows from 39 to 56%. And false alarms stay almost the same, at about 4%.

**Idea: The referee rule** (14:21)

Finding an attack is only half of the job. Now we must respond. But there is a danger. Every detector sometimes makes mistakes. If we block a sender after one single alert, we will sometimes block an innocent user.

So AI-Qalqon works like a football referee. One foul is not a red card. Each alert gives points to the address of the sender. The points are counted over the last ten minutes.

At one point, the sender is slowed down. That is the yellow card. At three points, the sender is blocked. That is the red card.

**Slide 11** (14:59)

Slide eleven shows this as a staircase.

Any score above zero: the event is written to the log, and nothing else happens.

One point or more: rate limiting. The sender may pass only 20 packets per second, for ten minutes.

Three points or more: all traffic from that sender is dropped for ten minutes. Each repeat doubles the time, up to 24 hours.

The table shows how many points one alert is worth. Most attacks give one point. The most dangerous class, U2R, gives two. An alert that comes only from the autoencoder gives half a point, because an unusual flow is not always an attack.

So three scan alerts from one address mean a block. One false alarm means only a short slow-down.

**Slide 12** (15:49)

Slide twelve is algorithm six. The same idea, but for websites.

Here the program watches each visitor. For every visitor address, it measures 16 things about behaviour. How many requests per second? How many pages that do not exist? How many login attempts?

Simple rules catch four known behaviours. A flood is too many requests. Brute force is guessing passwords again and again. Injection is hiding commands inside a web address. And a scan is searching for hidden files.

For unknown behaviour there is an Isolation Forest. It learns how the normal visitors of this site behave.

**Idea: Isolation Forest** (16:32)

The idea is simple. An unusual visitor is easy to isolate from the crowd, with just a few cuts. An ordinary visitor, in the middle of the crowd, needs many cuts. Few cuts means unusual.

**Slide 12** (16:46)

The decision is carried out in one of two ways: through the Cloudflare service, or by AI-Qalqon's own gate in front of the site.

In the built-in demonstration, all four attackers were blocked, and no normal visitor was disturbed.

## Part 6: Reading the results

Part six. Reading the results.

**Slide 13** (17:05)

Slide thirteen is the second divider. It opens the section with the proof.

**Idea: Four words for reading results** (17:11)

To read the result slides, you need four words. Imagine the test as two groups: about 12,800 attack flows, and 9,700 normal flows.

Recall asks: of all the attacks, how many did we catch? AI-Qalqon catches about 75 out of 100.

The false alarm rate asks: of all the normal flows, how many did we flag by mistake? About 4 out of 100.

Precision asks: when the alarm rings, how often is it a real attack? Here, 96 times out of 100.

And F1 is one combined mark. It is high only when precision and recall are both high. So it is a fair single score.

**Slide 14** (17:57)

Now slide fourteen. Eight detectors took the same exam. Each bar is an F1 score.

The grey bars are single models: classic methods, like the decision tree and the random forest, and several neural networks.

The green bar is the hybrid. It has the best score: 84.4%.

On the right: precision is 96%, so 24 of every 25 alarms are real. And false alarms are 4.1%.

You may ask: why not 99%? On data like the training data, the network does reach 99.7%. But this exam was made hard on purpose. It is full of attacks that were never in the textbook.

**Slide 15** (18:43)

Slide fifteen is the most important result. It separates the attacks into known kinds, in grey, and brand new kinds, in green.

The random forest finds 76% of the known kinds, but only 16% of the new ones.

Our classifier alone finds 39% of the new ones.

The hybrid finds 56%. That is three and a half times more than the random forest.

And in high-sensitivity mode, it finds 79%.

The small table shows three difficult attacks. For example, one flood attack goes from 47%, to 78, to almost 100.

**Slide 16** (19:26)

Slide sixteen shows that the system has a dial. Remember the line of the autoencoder, P99?

**Idea: Where to draw the line** (19:34)

If we lower the line, more flows are flagged. We catch more attacks, but we also ring more false alarms.

**Slide 16** (19:42)

With the default line, we find 75% of the attacks, with 4% false alarms. That is safe for automatic blocking.

With the lower line, P90, we find over 90% of the attacks. But false alarms rise to 10%.

That setting is good when a person checks the alarms. The owner of the network chooses the balance.

**Slide 17** (20:06)

Slide seventeen tests the whole chain, not only detection. The test traffic was replayed with 500 honest computers and 310 attacking computers.

Green shows the attack traffic that was stopped. Red shows the honest computers that were blocked by mistake.

If we block on the very first alert, we stop 95% of the attack traffic. But we also block more than half of the honest computers. That is unacceptable.

With the three-point rule, we still stop 82% of the attack traffic, and only 1.6% of honest computers are ever blocked. This is the referee idea, proven with numbers.

Loud attacks are stopped almost completely: over 99% of DoS, and 97% of probes. Quiet attacks, like R2L, are much harder. The deck is honest about that, and we will see it again in the limits.

**Slide 18** (21:06)

Slide eighteen is about speed. A defence that is slow is useless.

The full chain handles about 182 thousand flows every second, on an ordinary processor, without a graphics card. The whole test, 22 and a half thousand flows, is analysed in about one fifth of a second.

The chart shows that working in groups, called batches, is faster. One flow alone is slow. A thousand together are very fast.

Finally, it was tried with real packets. A flood source was blocked after 9 flows, a scanner after 3, and no honest client was blocked.

## Part 7: Why it matters

Part seven. Why it matters.

**Slide 19** (21:49)

Slide nineteen is the third divider. It opens the section about the value of the system.

**Slide 20** (21:55)

Slide twenty gives six reasons to choose AI-Qalqon. You already know the evidence for each one.

It sees unknown attacks. It acts by itself, without waiting for a person. And it protects real users from wrong blocks.

It is small and fast. It works with the firewalls that people already have. And it is open: every decision is written to a log.

**Slide 21** (22:20)

Slide twenty-one shows three ways to use it.

First, as a network guard, on a server that you control. It reads the packets and writes firewall rules.

Second, in Cloudflare mode, for a website on shared hosting, where you cannot install anything. Cloudflare is a service that stands in front of websites. This mode is slower. It reacts in 3 to 4 minutes, because the traffic statistics arrive late.

Third, as a reverse proxy: a small gate program that you put in front of your own site.

All three start in test mode. They only watch and write a log. Nothing is changed until you switch enforcement on.

**Slide 22** (23:03)

Slide twenty-two answers a fair question. Is it safe to let a program block people automatically?

Six safeguards keep mistakes small. It starts in test mode. And every block ends by itself, after a set time.

Important addresses can be put on a whitelist, so they are never blocked. In the website modes, an emergency breaker stops the automation if it creates too many rules.

A single alert never blocks anyone. And in Cloudflare mode, one command removes every rule that the program made.

In the tests, no honest client was blocked in the real-packet test, and only 1.6% of honest computers in the replay.

**Slide 23** (23:46)

Slide twenty-three asks: who benefits?

Organisations get protection day and night, without a large team. Administrators get fewer alarms, and almost all of them are real.

Website owners are protected even on cheap shared hosting. And students get a working system to study and improve.

**Slide 24** (24:07)

Slide twenty-four shows the live dashboard. Scan the code, or open the address in a browser.

On the left, network traffic is replayed, and you can watch attackers being blocked.

On the right, a website is attacked in four ways, and the attack traffic is stopped. The dashboard is in Uzbek, and it runs in test mode.

## Part 8: Limits and recap

Part eight. Limits and recap.

**Slide 25** (24:34)

A good presentation is honest about its limits. Slide twenty-five lists four of them.

Quiet attacks are still hard: only about 23% of R2L attacks are found at the default setting.

The results come from a benchmark and a replay, not yet from a real company network.

Cloudflare mode needs 3 to 4 minutes. And when it captures traffic in real time, it sees only the packet headers, not the content.

The next steps follow from that: try it on a real network in test mode, retrain it on newer data, add features for quiet attacks, and send notifications.

**Slide 26** (25:14)

The last slide invites the audience to act: try the live demo, read the code, or run a pilot in test mode.

**Idea: Five ideas to remember** (25:22)

Let us repeat the five ideas to remember.

One. The classifier is a neural network that recognises known kinds of attack, and names them.

Two. The autoencoder learns only normal traffic, so it can notice attacks that nobody has seen before.

Three. Together they form the hybrid, which beats every single model.

Four. The system collects points before it blocks, so honest users are almost never punished.

Five. It is fast, it starts in safe test mode, and the deck is honest about its limits.

Now you can explain AI-Qalqon in your own words. Thank you for watching.

