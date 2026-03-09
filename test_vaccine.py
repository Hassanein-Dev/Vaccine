#!/usr/bin/env python3
"""
Test script demonstrating the Vaccine SQL injection scanner
"""

import subprocess
import sys

def print_section(title):
    print("\n" + "="*70)
    print(f"  {title}")
    print("="*70 + "\n")

def run_test(description, command):
    print(f"Test: {description}")
    print(f"Command: {command}\n")
    
    try:
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=30
        )
        print(result.stdout)
        if result.stderr:
            print("Errors:", result.stderr)
    except subprocess.TimeoutExpired:
        print("Test timed out after 30 seconds")
    except Exception as e:
        print(f"Error running test: {e}")
    
    print("-" * 70)

def main():
    print_section("VACCINE - SQL Injection Scanner Test Suite")
    
    print("These tests demonstrate how the vaccine scanner works.")
    print("⚠️  WARNING: Only test on authorized systems!")
    print("\nRecommended test sites:")
    print("  - http://testphp.vulnweb.com/artists.php?artist=1")
    print("  - http://testhtml5.vulnweb.com/")
    print("\n")
    
    # Test 1: Show help
    print_section("Test 1: Display Help")
    run_test(
        "Show help and usage information",
        "python3 vaccine.py --help"
    )
    
    # Test 2: Basic scan (example URL - may not be live)
    print_section("Test 2: Basic GET Scan")
    run_test(
        "Scan a vulnerable test site (Acunetix test site)",
        'python3 vaccine.py "http://testphp.vulnweb.com/artists.php?artist=1"'
    )
    
    # Test 3: Custom output file
    print_section("Test 3: Custom Output File")
    run_test(
        "Scan with custom output file",
        'python3 vaccine.py -o custom_results.json "http://testphp.vulnweb.com/listproducts.php?cat=1"'
    )
    
    print_section("Test Suite Complete")
    print("Check the generated JSON files for detailed results:")
    print("  - vaccine_results.json")
    print("  - custom_results.json")
    print("\nNote: Some tests may fail if the test sites are not reachable.")

if __name__ == '__main__':
    main()
