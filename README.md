# Vaccine - SQL Injection Detection Tool

A Python-based SQL injection scanner that detects vulnerabilities in web applications.

## Overview

Vaccine is an educational tool designed to detect SQL injection vulnerabilities by testing various injection methods against web applications. It supports multiple database engines and injection techniques.

## Features

### Supported Injection Methods (4)
1. **Error-Based**: Detects SQL errors in responses
2. **Union-Based**: Tests UNION SELECT queries
3. **Boolean-Based**: Blind SQL injection using boolean logic
4. **Time-Based**: Blind SQL injection using time delays

### Supported Database Engines (5)
1. **MySQL**
2. **PostgreSQL**
3. **Microsoft SQL Server (MSSQL)**
4. **Oracle**
5. **SQLite**

### Capabilities
- ✅ Detects vulnerable parameters
- ✅ Identifies payload used
- ✅ Detects database type from error signatures
- ✅ Supports GET and POST methods
- ✅ Saves results to JSON file
- ✅ Customizable output file

## Requirements

```bash
pip install requests
```

Or use Python 3.6+ which includes `requests` in most distributions.

## Installation

1. Clone or download the project
2. Make the script executable:
```bash
chmod +x vaccine.py
```

3. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Basic Syntax

```bash
./vaccine.py [-o OUTPUT] [-X METHOD] URL
```

### Options

- `-o, --output`: Specify output file (default: `vaccine_results.json`)
- `-X, --method`: HTTP method to use - GET or POST (default: `GET`)
- `URL`: Target URL to scan (required)

### Examples

#### Simple GET request scan
```bash
./vaccine.py "http://testphp.vulnweb.com/artists.php?artist=1"
```

#### POST request with custom output file
```bash
./vaccine.py -X POST -o my_results.json "http://example.com/login.php"
```

#### Scan with multiple parameters
```bash
./vaccine.py "http://example.com/page.php?id=1&name=test&category=news"
```

## How It Works

### 1. **Error-Based Detection**
- Sends payloads designed to trigger SQL errors
- Analyzes response for database-specific error messages
- Identifies database type (MySQL, PostgreSQL, MSSQL, Oracle, SQLite)

**Example Payloads:**
- `'`
- `' OR '1'='1`
- `' OR '1'='1' --`

### 2. **Union-Based Detection**
- Tests UNION SELECT statements
- Detects column count using ORDER BY
- Checks for response length changes

**Example Payloads:**
- `' UNION SELECT NULL--`
- `' UNION SELECT NULL,NULL--`
- `1' ORDER BY 1--`

### 3. **Boolean-Based Detection**
- Sends true and false conditions
- Compares responses for differences
- Detects blind SQL injection

**Example Payloads:**
- True: `1' AND '1'='1`
- False: `1' AND '1'='2`

### 4. **Time-Based Detection**
- Injects time delay functions
- Measures response time
- Detects blind SQL injection via timing attacks

**Example Payloads:**
- MySQL: `1' AND SLEEP(5)--`
- MSSQL: `1' WAITFOR DELAY '0:0:5'--`
- PostgreSQL: `1' AND pg_sleep(5)--`

## Output

Results are saved in JSON format with the following structure:

```json
{
    "url": "http://example.com/page.php?id=1",
    "method": "GET",
    "timestamp": "2025-11-12T10:30:00.000000",
    "vulnerable": true,
    "vulnerabilities": [
        {
            "type": "Error-Based",
            "parameter": "id",
            "payload": "' OR '1'='1",
            "database": ["MySQL"],
            "evidence": "SQL error detected in response"
        }
    ]
}
```

## Testing Sites

**⚠️ IMPORTANT: Only test on websites you own or have explicit permission to test!**

Legal testing sites:
- http://testphp.vulnweb.com/ (Acunetix test site)
- http://testhtml5.vulnweb.com/
- DVWA (Damn Vulnerable Web Application) - local installation
- WebGoat - local installation
- bWAPP - local installation

## Architecture

```
vaccine.py
├── VaccineScanner Class
│   ├── __init__(): Initialize scanner with URL, method, output file
│   ├── parse_url(): Parse URL and extract parameters
│   ├── make_request(): Make HTTP requests with error handling
│   ├── detect_database(): Identify database from error signatures
│   ├── test_error_based(): Error-based injection testing
│   ├── test_union_based(): Union-based injection testing
│   ├── test_boolean_based(): Boolean-based injection testing
│   ├── test_time_based(): Time-based injection testing
│   ├── extract_database_info(): Extract DB info (placeholder)
│   ├── save_results(): Save scan results to JSON
│   └── scan(): Main scanning orchestration
└── main(): CLI argument parsing and execution
```

## Limitations

1. **Database Extraction**: The current implementation detects vulnerabilities but doesn't fully implement database dumping (this requires extensive payload crafting per database type)
2. **POST Parameters**: POST body parameters need to be included in URL query string format
3. **Authentication**: No built-in authentication support
4. **Rate Limiting**: No built-in rate limiting or evasion techniques

## Future Enhancements

- [ ] Complete database enumeration and dumping
- [ ] Support for POST body parameters
- [ ] Cookie-based parameter testing
- [ ] Header-based injection testing
- [ ] Authentication support (Basic, Digest, Token)
- [ ] WAF detection and evasion
- [ ] Custom User-Agent support
- [ ] Multi-threaded scanning
- [ ] Proxy support

## Legal Disclaimer

This tool is for **educational purposes only**. Only use this tool on:
- Your own websites
- Websites you have explicit written permission to test
- Authorized penetration testing environments

Unauthorized access to computer systems is illegal. The authors are not responsible for misuse of this tool.

## Project Structure

```
Vaccine/
├── vaccine.py          # Main scanner script
├── README.md          # This file
├── requirements.txt   # Python dependencies
└── Vaccine.txt       # Project specification
```