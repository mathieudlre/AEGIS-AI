# Safe laboratory

Images and configuration of the isolated lab targets, plus synthetic events in `fixtures/`.

Only synthetic fixtures or explicitly authorized logs may enter this folder. No live targets, real IP credentials, malware or personal data. The example events are fictitious and replay offline.

Fixture expected behavior: with a proposed rule threshold of 3 failures followed by success within 10 minutes for the same actor and asset, lab-1 through lab-4 produce one alert; lab-benign-1 is not part of that alert. Replaying a batch must not duplicate events or alert. Use an isolated fake LLM provider initially. Public demos use only these synthetic datasets and cannot execute response actions.
