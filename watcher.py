import os
import time

def main():
    url = input("Enter website to scan (or 'quit' to exit): ")
    if url.lower() == 'quit':
        return
    username = input("Enter username (or press Enter to skip): ")
    password = input("Enter password (or press Enter to skip): ")
    interval = int(input("Enter scan interval in minutes (e.g., 60): "))
    while True:
        # Call your main.py with arguments
        os.system(f'python3 main.py --url "{url}" --username "{username}" --password "{password}" --noinput')
        print(f"Waiting {interval} minutes before next scan...")
        time.sleep(interval * 60)

if __name__ == "__main__":
    main()