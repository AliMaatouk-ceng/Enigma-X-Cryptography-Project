# EnigmaX
    pip install -r requirements.txt
    python demo.py
    python -m unittest discover -s tests -v
    python -m enigmax keygen --name alice        # and: --name bob
    python -m enigmax listen  --key bob.key   --peer alice.pub
    python -m enigmax connect --key alice.key --peer bob.pub
Teaching code (not constant-time, unaudited). Never commit *.key files.
