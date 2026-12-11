# Team Cache — How we collaborate

Work on the public GitHub repository: https://github.com/Tillbohr/intrusion-detector

1. Pull the latest main: `git checkout main` then `git pull origin main`.
2. Create your own feature branch: `git checkout -b feature/kaleb-rules` (replace name/task).
3. Edit only the files for your component when possible; coordinate changes to shared models.
4. Run `python -m unittest discover -s tests -v` before committing.
5. Commit: `git add .` then `git commit -m "Describe what changed"`.
6. Push: `git push -u origin feature/kaleb-rules`.
7. Open a pull request on GitHub so another teammate can review before merging into main.

Avoid committing `.venv/`, large derived output files, personal paths or credentials. The original project PCAPNG captures are already tracked in the repository. Do not duplicate them in each branch or add other large datasets without agreement.

`cache_ids/models.py` is shared by everyone, so agree as a team before changing it.

Official results, including the Wireshark counts the parser is checked against, are in [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md).
