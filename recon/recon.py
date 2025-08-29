import requests
import socket

def get_headers(url):
    try:
        response = requests.get(url, timeout=10)
        return dict(response.headers)
    except Exception as e:
        print(f"Error: {e}")
        return {}

def guess_tech_stack(headers):
    techs = []
    if 'Server' in headers:
        techs.append(headers['Server'])
    if 'X-Powered-By' in headers:
        techs.append(headers['X-Powered-By'])
    if 'Set-Cookie' in headers and 'PHPSESSID' in headers['Set-Cookie']:
        techs.append('PHP')
    return list(set(techs))

def get_ip_and_location(url):
    try:
        hostname = url.split('//')[-1].split('/')[0]
        ip = socket.gethostbyname(hostname)
        location = "Not Implemented"  # IP location can be done later if needed
        return ip, location
    except:
        return "N/A", "N/A"

def run_recon(target_url):
    headers = get_headers(target_url)
    techs = guess_tech_stack(headers)
    ip, location = get_ip_and_location(target_url)
    recon_result = {
        "target_url": target_url,
        "headers": headers,
        "technologies": techs,
        "ip": ip,
        "location": location
    }
    # Save for report auto-fetch
    with open("datasets/recon_result.json", "w") as f:
        import json
        json.dump(recon_result, f, indent=2)
    return recon_result

if __name__ == "__main__":
    url = input("Enter target URL: ").strip()
    result = run_recon(url)
    from pprint import pprint
    pprint(result)
