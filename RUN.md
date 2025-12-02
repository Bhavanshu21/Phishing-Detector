# How to Run the AI-Powered Phishing Detector

## Quick Start Guide

### Step 1: Install Python Dependencies

Open PowerShell or Command Prompt in the project directory and run:

```bash
pip install -r requirements.txt
```

**Note:** If you encounter permission errors, use:
```bash
pip install --user -r requirements.txt
```

### Step 2: Run the Application

Execute the Flask server:

```bash
python app.py
```

You should see output like:
```
 * Running on http://0.0.0.0:5000
 * Running on http://127.0.0.1:5000
```

### Step 3: Open in Browser

Open your web browser and navigate to:
```
http://localhost:5000
```

or

```
http://127.0.0.1:5000
```

## Alternative: Using the Batch File (Windows)

Simply double-click `run.bat` to start the application automatically.

## Troubleshooting

### Issue: "pip is not recognized"
- Make sure Python is installed and added to PATH
- Try using `python -m pip install -r requirements.txt` instead

### Issue: "Module not found" errors
- Make sure you've installed all requirements: `pip install -r requirements.txt`
- Try upgrading pip: `python -m pip install --upgrade pip`

### Issue: Port 5000 is already in use
- Change the port in `app.py` (last line): `app.run(debug=True, host='0.0.0.0', port=5001)`
- Or close the application using port 5000

### Issue: "whois" module errors
- Some domains may not be accessible via WHOIS
- This is normal - the application will continue to work with other detection methods

## Stopping the Application

Press `Ctrl + C` in the terminal to stop the server.

