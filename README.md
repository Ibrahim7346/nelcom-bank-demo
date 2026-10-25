# NELCOM Bank Demo

NELCOM is a fictional banking dashboard built with Python, Flask, SQLite, HTML, CSS, and JavaScript as a learning and cybersecurity portfolio project.

## Features
- Registration and login
- Password hashing
- Google sign-in integration
- Password recovery for local development
- Profile editing and avatar uploads
- Dashboard and account overview
- Simulated transfers and transaction history
- Beneficiary management
- Demo balance restoration

## Run locally

Create and activate a virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate

Install dependencies:

    pip install -r requirements.txt

Configure required environment variables in a local `.env` file. Never publish real credentials.

Start the application:

    python app.py

Open http://127.0.0.1:5000

Google sign-in requires valid OAuth credentials and a configured redirect URI.

## Tests

Run the automated authentication tests with:

    python -m unittest discover -s tests -v

The tests use a temporary SQLite database rather than your local demo database.

## Safety notice

This is a fictional banking demo, not a real bank. Transfers are simulated and do not move real money. Never enter real banking passwords, PINs, or OTPs.

This project has not undergone a production security audit. Do not deploy it for real banking activity.

## License

No license has been selected yet.
