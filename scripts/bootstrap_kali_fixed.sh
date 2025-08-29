#!/usr/bin/env bash
set -euo pipefail

# OffSec AI bootstrap for fresh Kali Linux - FIXED VERSION
# This script installs OS tools, Python toolchain, Ollama + Llama 2, and Python deps.
# Usage: sudo bash scripts/bootstrap_kali_fixed.sh

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: sudo bash scripts/bootstrap_kali_fixed.sh" >&2
  exit 1
fi

echo "Checking network connectivity..."
if ! ping -c 1 8.8.8.8 >/dev/null 2>&1; then
  echo "Warning: Network connectivity issues detected. Some packages may fail to install."
  echo "Consider fixing network/DNS before continuing."
  read -p "Continue anyway? (y/N): " -n 1 -r
  echo
  if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    exit 1
  fi
fi

export DEBIAN_FRONTEND=noninteractive

# Try to update package lists (continue even if it fails)
echo "Updating package lists..."
apt-get update -y || echo "Warning: Package update failed, continuing with existing lists..."

# Check for existing Python 3.10.1 installation
echo "Checking for existing Python 3.10.1 installation..."
if [ -d "Python-3.10.1" ]; then
  echo "✅ Found Python-3.10.1 folder in main directory"
  PYTHON_BIN="./Python-3.10.1/python"
  if [ -f "$PYTHON_BIN" ]; then
    echo "✅ Using local Python 3.10.1: $PYTHON_BIN"
  else
    echo "⚠️  Python executable not found in Python-3.10.1 folder"
    PYTHON_BIN="python3"
  fi
elif command -v python3.10 >/dev/null 2>&1; then
  echo "✅ Found system Python 3.10"
  PYTHON_BIN="python3.10"
elif command -v python3 >/dev/null 2>&1; then
  echo "⚠️  Using system Python 3"
  PYTHON_BIN="python3"
else
  echo "❌ No Python found, attempting to install Python 3.10..."
  if apt-get install -y python3.10 python3.10-venv python3.10-dev 2>/dev/null; then
    PYTHON_BIN="python3.10"
    echo "✅ Successfully installed Python 3.10"
  else
    echo "❌ Could not install Python 3.10"
    exit 1
  fi
fi

echo "Using Python: $PYTHON_BIN"

# Test if the Python executable works
if ! $PYTHON_BIN --version >/dev/null 2>&1; then
  echo "❌ Python executable $PYTHON_BIN is not working"
  if [ -d "Python-3.10.1" ]; then
    echo "Trying to find working Python executable in Python-3.10.1 folder..."
    # Look for common Python executable names
    for py_exec in "python" "python3" "python3.10" "python.exe"; do
      if [ -f "Python-3.10.1/$py_exec" ] && "Python-3.10.1/$py_exec" --version >/dev/null 2>&1; then
        PYTHON_BIN="Python-3.10.1/$py_exec"
        echo "✅ Found working Python: $PYTHON_BIN"
        break
      fi
    done
  fi
  
  # Final fallback
  if ! $PYTHON_BIN --version >/dev/null 2>&1; then
    echo "❌ No working Python found, trying system Python..."
    PYTHON_BIN="python3"
  fi
fi

PYTHON_VERSION=$($PYTHON_BIN --version 2>&1 | cut -d' ' -f2)
echo "Python version: $PYTHON_VERSION"

# Check Python version compatibility
PYTHON_MAJOR=$(echo $PYTHON_VERSION | cut -d'.' -f1)
PYTHON_MINOR=$(echo $PYTHON_VERSION | cut -d'.' -f2)

echo "Python version detected: $PYTHON_MAJOR.$PYTHON_MINOR"

if [ "$PYTHON_MAJOR" -eq 3 ] && [ "$PYTHON_MINOR" -ge 11 ]; then
  echo "WARNING: Python $PYTHON_VERSION is not compatible with TensorFlow 2.15!"
  echo "TensorFlow 2.15 only supports Python 3.9 and 3.10."
  echo "Some features may not work properly."
  echo ""
  read -p "Continue anyway? (y/N): " -n 1 -r
  echo
  if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo "Please install Python 3.9 or 3.10 and run this script again."
    exit 1
  fi
fi

# System packages
echo "Installing system packages..."
apt-get install -y \
  build-essential cmake git curl wget unzip \
  nmap nikto xsser amass wfuzz sqlmap \
  jq ca-certificates pkg-config libssl-dev libffi-dev \
  libxml2-dev libxslt1-dev zlib1g-dev || {
  echo "Warning: Some packages failed to install. Continuing with available packages..."
}

# Ensure Nuclei is installed (Kali package or official installer as fallback)
echo "Ensuring Nuclei is installed..."
if ! command -v nuclei >/dev/null 2>&1; then
  echo "Installing nuclei via apt..."
  if apt-get install -y nuclei >/dev/null 2>&1; then
    echo "✅ nuclei installed via apt"
  else
    echo "apt install nuclei failed, using ProjectDiscovery installer..."
    if curl -fsSL https://install.projectdiscovery.io | sh -s -- -b /usr/local/bin nuclei >/dev/null 2>&1; then
      echo "✅ nuclei installed via ProjectDiscovery installer"
    else
      echo "❌ Failed to install nuclei via both apt and installer"
    fi
  fi
else
  echo "nuclei already installed"
fi

if command -v nuclei >/dev/null 2>&1; then
  echo "Nuclei: $(nuclei -version 2>/dev/null || nuclei --version 2>/dev/null || echo 'version unknown')"
fi

# Ensure nuclei is reachable on PATH (symlink if needed)
if [ -x "/usr/local/bin/nuclei" ] && ! command -v nuclei >/dev/null 2>&1; then
  echo "Linking /usr/local/bin/nuclei to /usr/bin/nuclei for PATH visibility..."
  ln -sf /usr/local/bin/nuclei /usr/bin/nuclei || true
fi

# Ensure other scanning tools are installed (ffuf, commix, etc.)
echo "Ensuring additional scanners are installed..."
for tool in ffuf commix nikto sqlmap wfuzz amass xsser; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Installing $tool via apt..."
    apt-get install -y "$tool" >/dev/null 2>&1 || echo "Warning: could not install $tool via apt"
  else
    echo "$tool already installed"
  fi
done

# Install additional dependencies for chromedriver compatibility
echo "Installing chromedriver compatibility dependencies..."
apt-get install -y \
  libnss3 libatk-bridge2.0-0 libdrm2 libxkbcommon0 \
  libxcomposite1 libxdamage1 libxrandr2 libgbm1 \
  libasound2 libxss1 libgtk-3-0 libxshmfence1 \
  libgconf-2-4 libdbus-1-3 libatspi2.0-0 \
  libdrm-common libxcb-dri3-0 libxcb1 \
  libx11-xcb1 libxcb-glx0 libxcb-keysyms1 \
  libxcb-image0 libxcb-shm0 libxcb-icccm4 \
  libxcb-sync1 libxcb-render-util0 libxcb-randr0 \
  libxcb-shape0 libxcb-screensaver0 libxcb-xfixes0 \
  libxcb-xinerama0 libxcb-xkb1 libxcb-xtest0 \
  libxcb-xv0 libxcb-dri2-0 libxcb-dri3-0 \
  libxcb-present0 libxcb-sync1 libxcb-xf86dri0 \
  libxcb-dri2-0 libxcb-glx0 libxcb-keysyms1 \
  libxcb-image0 libxcb-shm0 libxcb-icccm4 \
  libxcb-sync1 libxcb-render-util0 libxcb-randr0 \
  libxcb-shape0 libxcb-screensaver0 libxcb-xfixes0 \
  libxcb-xinerama0 libxcb-xkb1 libxcb-xtest0 \
  libxcb-xv0 libxcb-dri2-0 libxcb-dri3-0 \
  libxcb-present0 libxcb-sync1 libxcb-xf86dri0 || {
  echo "Warning: Some chromedriver dependencies failed to install. Continuing..."
}

# Install additional system libraries that might be missing
echo "Installing additional system libraries..."
apt-get install -y \
  fonts-liberation fonts-noto-color-emoji \
  libappindicator3-1 libindicator3-7 \
  libnotify4 libnss3 libxtst6 xdg-utils \
  libgconf-2-4 libgtk2.0-0 libxss1 \
  libasound2 libatk1.0-0 libc6 libcairo2 \
  libcups2 libdbus-1-3 libexpat1 libfontconfig1 \
  libfreetype6 libgcc1 libgconf-2-4 libgdk-pixbuf2.0-0 \
  libglib2.0-0 libgtk-3-0 libnspr4 libpango-1.0-0 \
  libpangocairo-1.0-0 libstdc++6 libx11-6 libx11-xcb1 \
  libxcb1 libxcomposite1 libxcursor1 libxdamage1 \
  libxext6 libxfixes3 libxi6 libxrandr2 libxrender1 \
  libxss1 libxtst6 ca-certificates || {
  echo "Warning: Some additional libraries failed to install. Continuing..."
}

# Create project venv
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PROJECT_DIR"

# Always recreate venv with local Python 3.10.1 for best compatibility
if [ -d "venv" ]; then
  echo "Removing existing virtual environment to recreate with Python 3.10.1..."
  rm -rf venv
fi

echo "Creating virtual environment with $PYTHON_BIN..."

# Check if the Python executable has the venv module
if ! $PYTHON_BIN -c "import venv" 2>/dev/null; then
  echo "⚠️  Python $PYTHON_BIN doesn't have the venv module"
  echo "Trying to install venv module..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get install -y python3.10-venv || echo "Could not install python3.10-venv"
  fi
fi

$PYTHON_BIN -m venv venv
if [ $? -ne 0 ]; then
  echo "Failed to create virtual environment with $PYTHON_BIN"
  echo "Trying to create with python3..."
  python3 -m venv venv
fi

# Always activate the virtual environment
echo "Activating virtual environment..."
source venv/bin/activate

# Verify we're using the correct Python
echo "Active Python: $(which python)"
echo "Active Python version: $(python --version)"

# Check if the venv is using the correct Python version
VENV_PYTHON_VERSION=$(python --version 2>&1 | cut -d' ' -f2)
if [[ "$VENV_PYTHON_VERSION" != "3.10.1" ]]; then
  echo "⚠️  Warning: Virtual environment is using Python $VENV_PYTHON_VERSION instead of 3.10.1"
  echo "This may cause compatibility issues with TensorFlow 2.15"
  echo ""
  read -p "Continue anyway? (y/N): " -n 1 -r
  echo
  if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo "Please check your Python 3.10.1 installation and run the script again"
    exit 1
  fi
else
  echo "✅ Virtual environment is using Python 3.10.1 - Perfect for TensorFlow 2.15!"
fi

# Upgrade pip in the virtual environment
python -m pip install --upgrade pip wheel setuptools

# Ensure chromedriver-autoinstaller is available in venv
echo "Installing chromedriver-autoinstaller into venv..."
pip install -q chromedriver-autoinstaller || true

# Install Python dependencies
echo "Installing Python dependencies..."
if [ -f "requirements.txt" ]; then
  echo "Installing from requirements.txt..."
  
  # First install core dependencies
  echo "Installing core dependencies..."
  pip install requests rich beautifulsoup4 lxml urllib3 python-nmap aiohttp dnspython paramiko cryptography pycryptodome vulners python-owasp-zap-v2.4 selenium chromedriver-autoinstaller matplotlib
  
  # Install numpy first (required for TensorFlow)
  echo "Installing numpy..."
  pip install "numpy==1.26.4"
  
  # Install TensorFlow CPU version specifically for Python 3.10
  echo "Installing TensorFlow CPU version for Python 3.10..."
  
  # Check if we're using Python 3.10.x (including 3.10.1)
  if [ "$PYTHON_MAJOR" -eq 3 ] && [ "$PYTHON_MINOR" -eq 10 ]; then
    echo "✅ Python 3.10.x detected - Perfect for TensorFlow 2.15.1!"
    echo "Installing TensorFlow 2.15.1 CPU version..."
    
    # Try the full TensorFlow package first
    if pip install "tensorflow==2.15.1"; then
      echo "✅ TensorFlow 2.15.1 CPU version installed successfully!"
    else
      echo "⚠️  Full TensorFlow installation failed, trying CPU-only build..."
      if pip install "tensorflow-cpu==2.15.1"; then
        echo "✅ TensorFlow CPU 2.15.1 installed successfully!"
      else
        echo "❌ TensorFlow installation failed completely"
        echo "   You may need to install it manually later"
      fi
    fi
  else
    echo "⚠️  Warning: TensorFlow 2.15.1 requires Python 3.10.x"
    echo "   Current Python version: $PYTHON_VERSION"
    echo "   Attempting to install anyway (may fail)..."
    if pip install "tensorflow==2.15.1"; then
      echo "✅ TensorFlow 2.15.1 installed (may have compatibility issues)"
    else
      echo "❌ TensorFlow installation failed on incompatible Python version"
      echo "   Consider upgrading to Python 3.10 or using a different ML library"
    fi
  fi
  
  echo "✅ All Python dependencies installed!"
else
  echo "Warning: requirements.txt not found. Installing core dependencies manually..."
  
  # Manual installation of key dependencies
  pip install requests rich beautifulsoup4 lxml urllib3 python-nmap aiohttp dnspython paramiko cryptography pycryptodome vulners python-owasp-zap-v2.4 selenium chromedriver-autoinstaller matplotlib
  
  # Install numpy and TensorFlow
  pip install "numpy==1.26.4"
  if [ "$PYTHON_MAJOR" -eq 3 ] && [ "$PYTHON_MINOR" -eq 10 ]; then
    echo "✅ Python 3.10.x detected - Perfect for TensorFlow 2.15.1!"
    echo "Installing TensorFlow 2.15.1 CPU version..."
    
    # Try the full TensorFlow package first
    if pip install "tensorflow==2.15.1"; then
      echo "✅ TensorFlow 2.15.1 CPU version installed successfully!"
    else
      echo "⚠️  Full TensorFlow installation failed, trying CPU-only build..."
      if pip install "tensorflow-cpu==2.15.1"; then
        echo "✅ TensorFlow CPU 2.15.1 installed successfully!"
      else
        echo "❌ TensorFlow installation failed completely"
        echo "   You may need to install it manually later"
      fi
    fi
  else
    echo "⚠️  Warning: Installing TensorFlow on incompatible Python version"
    if pip install "tensorflow==2.15.1"; then
      echo "✅ TensorFlow 2.15.1 installed (may have compatibility issues)"
    else
      echo "❌ TensorFlow installation failed on incompatible Python version"
      echo "   Consider upgrading to Python 3.10 or using a different ML library"
    fi
  fi
fi

# Ollama install
if ! command -v ollama >/dev/null 2>&1; then
  echo "Installing Ollama..."
  if curl -fsSL https://ollama.com/install.sh | sh; then
    systemctl enable ollama || echo "Warning: Could not enable Ollama service"
    systemctl restart ollama || echo "Warning: Could not restart Ollama service"
    echo "Ollama installed and service started"
  else
    echo "Warning: Ollama installation failed. You may need to install it manually."
  fi
else
  echo "Ollama already installed"
fi

# Ensure Ollama service is running
if command -v ollama >/dev/null 2>&1; then
  echo "Starting Ollama service..."
  systemctl start ollama || echo "Warning: Could not start Ollama service"
  
  # Wait for service to be ready
  echo "Waiting for Ollama service to be ready..."
  sleep 5
  
  # Check if service is running
  if systemctl is-active --quiet ollama; then
    echo "Ollama service is running"
    
    # Pull llama2 model
    echo "Pulling llama2 model (this may take a while)..."
    if ollama pull llama2; then
      echo "✅ Llama 2 model downloaded successfully!"
    else
      echo "Warning: Could not pull llama2 model. You may need to pull it manually later."
    fi
    
    # List available models
    echo "Available models:"
    ollama list || echo "Could not list models"
  else
    echo "Warning: Ollama service is not running. You may need to start it manually."
  fi
else
  echo "Ollama not available, skipping model download"
fi

# Create datasets directory structure if missing
mkdir -p datasets

# Handle chromedriver installation and permissions with multiple fallback methods
echo "Setting up chromedriver..."
CHROMEDRIVER_PATH=""

# Method 1: Check common chromedriver locations
echo "🔍 Method 1: Checking common chromedriver locations..."
for path in \
  "/usr/bin/chromedriver" \
  "/usr/lib/chromium/chromedriver" \
  "/usr/lib/chromium-browser/chromedriver" \
  "/snap/chromium/current/usr/lib/chromium-browser/chromedriver"; do
  if [ -f "$path" ]; then
    # Validate that this is actually ChromeDriver, not Chromium
    if "$path" --version 2>/dev/null | grep -q "^ChromeDriver "; then
      CHROMEDRIVER_PATH="$path"
      echo "✅ Found ChromeDriver at: $path"
      break
    fi
  fi
done

# Method 2: Check PATH for chromedriver
if [ -z "$CHROMEDRIVER_PATH" ]; then
  echo "🔍 Method 2: Checking PATH for chromedriver..."
  if command -v chromedriver >/dev/null 2>&1; then
    CHROMEDRIVER_PATH="$(command -v chromedriver)"
    echo "✅ Found chromedriver in PATH: $CHROMEDRIVER_PATH"
  fi
fi

# Method 3: Try to install chromium-driver package
if [ -z "$CHROMEDRIVER_PATH" ]; then
  echo "🔍 Method 3: Installing chromium-driver package..."
  if apt-get install -y chromium-driver; then
    echo "✅ chromium-driver installed successfully"
    # Try to locate the actual chromedriver binary installed by the package
    CANDIDATE=$(dpkg -L chromium-driver 2>/dev/null | grep '/chromedriver$' | head -n1 || true)
    if [ -n "${CANDIDATE:-}" ] && [ -f "$CANDIDATE" ]; then
      CHROMEDRIVER_PATH="$CANDIDATE"
    elif [ -f "/usr/lib/chromium/chromedriver" ]; then
      CHROMEDRIVER_PATH="/usr/lib/chromium/chromedriver"
    elif [ -f "/usr/lib/chromium-browser/chromedriver" ]; then
      CHROMEDRIVER_PATH="/usr/lib/chromium-browser/chromedriver"
    elif [ -f "/usr/bin/chromedriver" ]; then
      CHROMEDRIVER_PATH="/usr/bin/chromedriver"
    fi
  fi
fi

# Method 4: Try to install chromium package
if [ -z "$CHROMEDRIVER_PATH" ]; then
  echo "🔍 Method 4: Installing chromium package..."
  if apt-get install -y chromium; then
    echo "✅ chromium installed successfully"
    CHROMEDRIVER_PATH="/usr/bin/chromium"
  fi
fi

# Method 5: Try to install google-chrome-stable
if [ -z "$CHROMEDRIVER_PATH" ]; then
  echo "🔍 Method 5: Installing google-chrome-stable..."
  if apt-get install -y google-chrome-stable; then
    echo "✅ google-chrome-stable installed successfully"
    CHROMEDRIVER_PATH="/usr/bin/google-chrome"
  fi
fi

# Method 6: Try to install from snap (if available)
if [ -z "$CHROMEDRIVER_PATH" ] && command -v snap >/dev/null 2>&1; then
  echo "🔍 Method 6: Installing chromium from snap..."
  if snap install chromium; then
    echo "✅ chromium installed from snap successfully"
    CHROMEDRIVER_PATH="/snap/bin/chromium"
  fi
fi

# Method 7: Try to download chromedriver manually (version-matched to browser)
if [ -z "$CHROMEDRIVER_PATH" ]; then
  echo "🔍 Method 7: Downloading version-matched chromedriver..."
  # Detect installed Chromium/Chrome major version
  BROWSER_BIN=""
  for b in "/usr/bin/chromium" "/usr/bin/chromium-browser" "/snap/bin/chromium" "/usr/bin/google-chrome"; do
    if [ -x "$b" ]; then BROWSER_BIN="$b"; break; fi
  done
  if [ -n "$BROWSER_BIN" ]; then
    BROWSER_VER_RAW=$($BROWSER_BIN --version 2>/dev/null || true)
    BROWSER_MAJOR=$(echo "$BROWSER_VER_RAW" | sed -n 's/[^0-9]*\([0-9]\+\)\..*/\1/p')
    if [ -n "$BROWSER_MAJOR" ]; then
      MATCHED_RELEASE=$(curl -s "https://chromedriver.storage.googleapis.com/LATEST_RELEASE_$BROWSER_MAJOR" 2>/dev/null || true)
      if [ -n "$MATCHED_RELEASE" ]; then
        echo "Detected browser $BROWSER_VER_RAW → downloading ChromeDriver $MATCHED_RELEASE"
        if curl -L "https://chromedriver.storage.googleapis.com/$MATCHED_RELEASE/chromedriver_linux64.zip" -o /tmp/chromedriver.zip; then
          if unzip -q /tmp/chromedriver.zip -d /tmp/; then
            install -m 0755 /tmp/chromedriver /usr/local/bin/chromedriver || mv /tmp/chromedriver /usr/local/bin/chromedriver
            ln -sf /usr/local/bin/chromedriver /usr/bin/chromedriver
            CHROMEDRIVER_PATH="/usr/local/bin/chromedriver"
            echo "✅ Installed ChromeDriver $MATCHED_RELEASE to /usr/local/bin/chromedriver"
          fi
          rm -f /tmp/chromedriver.zip
        fi
      fi
    fi
  fi
fi

# Set permissions and create symlinks
if [ -n "$CHROMEDRIVER_PATH" ]; then
  echo "🔧 Setting up chromedriver permissions and symlinks..."
  
  # Set executable permissions
  if [ ! -f "$CHROMEDRIVER_PATH" ]; then
    CHROMEDRIVER_PATH="$(command -v chromedriver || true)"
  fi
  if [ -f "$CHROMEDRIVER_PATH" ]; then
    chmod +x "$CHROMEDRIVER_PATH" || true
  fi
  
  # Create/refresh symlink to /usr/bin/chromedriver pointing to the real driver
  if [ "$CHROMEDRIVER_PATH" != "/usr/bin/chromedriver" ]; then
    echo "Creating symlink: /usr/bin/chromedriver -> $CHROMEDRIVER_PATH"
    ln -sf "$CHROMEDRIVER_PATH" /usr/bin/chromedriver
  fi
  
  # Create additional symlinks for compatibility
  if [ ! -f "/usr/bin/chrome" ] && [ "$CHROMEDRIVER_PATH" != "/usr/bin/chrome" ]; then
    echo "Creating symlink from $CHROMEDRIVER_PATH to /usr/bin/chrome"
    ln -sf "$CHROMEDRIVER_PATH" /usr/bin/chrome
  fi
  
  # Verify chromedriver is working and is a real ChromeDriver
  echo "🧪 Testing chromedriver functionality..."
  CD_VER_OUT=$([ -x "$CHROMEDRIVER_PATH" ] && "$CHROMEDRIVER_PATH" --version 2>/dev/null || echo "")
  if echo "$CD_VER_OUT" | grep -q "^ChromeDriver "; then
    echo "✅ Chromedriver test passed: $CD_VER_OUT"
    
    # Additional test: Try to run a simple Selenium test
    echo "🧪 Running Selenium compatibility test..."
    cat > /tmp/test_selenium.py << EOF
import os
os.environ['DISPLAY'] = ':99'
os.environ['PYTHONPATH'] = '/tmp'

try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.chrome.service import Service
    
    options = Options()
    options.add_argument("--headless")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--disable-gpu")
    options.add_argument("--disable-extensions")
    options.add_argument("--disable-plugins")
    options.add_argument("--disable-images")
    options.add_argument("--disable-javascript")
    
    service = Service("$CHROMEDRIVER_PATH")
    driver = webdriver.Chrome(service=service, options=options)
    driver.get("data:text/html,<html><body><h1>Test</h1></body></html>")
    title = driver.title
    driver.quit()
    print("SUCCESS: Selenium test passed")
    exit(0)
except Exception as e:
    print(f"ERROR: Selenium test failed: {e}")
    exit(1)
EOF

    # Install selenium in a temporary environment for testing
    echo "Installing selenium for compatibility test..."
    pip install selenium >/dev/null 2>&1 || echo "Warning: Could not install selenium for test"
    
    # Run the test
    if python /tmp/test_selenium.py 2>/dev/null; then
      echo "✅ Selenium compatibility test passed!"
    else
      echo "⚠️  Selenium compatibility test failed - chromedriver may have dependency issues"
      echo "   This might cause issues when running the main scanner"
    fi
    
    # Clean up
    rm -f /tmp/test_selenium.py
  else
    echo "⚠️  Chromedriver test failed or not a real ChromeDriver: $CHROMEDRIVER_PATH"
    echo "    Version output: $CD_VER_OUT"
    echo "    Attempting to locate ChromeDriver from packages..."
    CANDIDATE=$(dpkg -L chromium-driver 2>/dev/null | grep '/chromedriver$' | head -n1 || true)
    if [ -n "$CANDIDATE" ] && [ -x "$CANDIDATE" ]; then
      ln -sf "$CANDIDATE" /usr/bin/chromedriver
      CHROMEDRIVER_PATH="$CANDIDATE"
      echo "✅ Symlinked /usr/bin/chromedriver → $CANDIDATE"
    fi
  fi
  
  echo "✅ Chromedriver setup completed: $(which chromedriver 2>/dev/null || echo 'Not in PATH')"
  
  # Additional system checks and fixes
  echo "🔧 Performing additional system compatibility checks..."
  
  # Ensure xvfb is available and always create helper script
  apt-get install -y xvfb >/dev/null 2>&1 || true
  cat > /tmp/start_xvfb.sh << 'EOF'
#!/bin/bash
export DISPLAY=:99
pkill -f "Xvfb :99" 2>/dev/null || true
Xvfb :99 -screen 0 1024x768x24 -ac +extension GLX +render -noreset >/dev/null 2>&1 &
echo "Virtual display started on :99"
EOF
  chmod +x /tmp/start_xvfb.sh || true
  echo "✅ Virtual display script available: /tmp/start_xvfb.sh"
  echo "   Run before scans if needed: bash /tmp/start_xvfb.sh"
  
  # Check if X11 display is available
  if [ -z "$DISPLAY" ]; then
    echo "ℹ️  No X11 display detected in this shell. You can start one with: bash /tmp/start_xvfb.sh"
  fi
  
  # Check for common system issues
  echo "🔍 Checking for common system issues..."
  
  # Check if running in container/VM
  if [ -f /.dockerenv ] || [ -f /run/.containerenv ] || grep -q "docker\|lxc" /proc/1/cgroup 2>/dev/null; then
    echo "⚠️  Running in container environment - chromedriver may need additional setup"
    echo "   Consider using --no-sandbox and --disable-dev-shm-usage flags"
  fi
  
  # Check available memory
  MEM_AVAILABLE=$(grep MemAvailable /proc/meminfo | awk '{print $2}')
  if [ "$MEM_AVAILABLE" -lt 1000000 ]; then
    echo "⚠️  Low memory detected (${MEM_AVAILABLE}KB) - chromedriver may fail"
    echo "   Consider closing other applications or increasing memory"
  fi
  
  # Check if running as root
  if [ "$EUID" -eq 0 ]; then
    echo "⚠️  Running as root - chromedriver may have permission issues"
    echo "   Consider running as non-root user for better compatibility"
  fi
  
else
  echo "❌ All chromedriver installation methods failed"
  echo "   Selenium crawler may not work. You may need to install manually:"
  echo "   sudo apt install chromium-driver"
  echo "   or download from: https://chromedriver.chromium.org/"
fi

# Final status check
echo ""
echo "=== Bootstrap Status ==="
echo "Python: $(python --version 2>/dev/null || echo 'Not available')"
echo "Pip: $(pip --version 2>/dev/null || echo 'Not available')"
echo "Virtual Environment: ${VIRTUAL_ENV:-'Not activated'}"
echo "Ollama: $(command -v ollama >/dev/null 2>&1 && echo 'Installed' || echo 'Not available')"

# Verify TensorFlow installation
echo "Verifying TensorFlow installation..."
if python -c "import tensorflow as tf; print(f'✅ TensorFlow {tf.__version__} installed successfully')" 2>/dev/null; then
  echo "✅ TensorFlow verification passed!"
  echo "✅ You can now run: python main.py"
else
  echo "❌ TensorFlow verification failed!"
  echo "   Attempting to install TensorFlow manually..."
  
  # Try manual installation as fallback
  pip install "numpy==1.26.4"
  pip install "tensorflow==2.15.1" || pip install "tensorflow-cpu==2.15.1"
  
  # Verify again
  if python -c "import tensorflow as tf; print(f'✅ TensorFlow {tf.__version__} installed successfully')" 2>/dev/null; then
    echo "✅ TensorFlow installation successful on second attempt!"
  else
    echo "❌ TensorFlow installation failed completely"
    echo "   You may need to install it manually: pip install tensorflow==2.15.1"
  fi
fi

# Verify chromedriver installation
echo "Verifying chromedriver installation..."
if command -v chromedriver >/dev/null 2>&1; then
  CHROMEDRIVER_VERSION=$(chromedriver --version 2>/dev/null | head -n1 || echo "Version unknown")
  echo "✅ Chromedriver verification passed: $CHROMEDRIVER_VERSION"
  echo "✅ Selenium crawler should work properly"
else
  echo "❌ Chromedriver verification failed!"
  echo "   Selenium crawler may not work. Try running the bootstrap script again."
  echo "   Or install manually: sudo apt install chromium-driver"
fi

# Python compatibility warning
if [ "$PYTHON_MAJOR" -eq 3 ] && [ "$PYTHON_MINOR" -ge 11 ]; then
  echo ""
  echo "⚠️  WARNING: Python $PYTHON_VERSION detected!"
  echo "   TensorFlow 2.15 is not compatible with Python 3.11+"
  echo "   Consider installing Python 3.10: sudo apt install python3.10 python3.10-venv"
  echo ""
  echo "Would you like to try installing Python 3.10 now?"
  read -p "Install Python 3.10? (y/N): " -n 1 -r
  echo
  if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo "Attempting to install Python 3.10..."
    if apt-get install -y python3.10 python3.10-venv python3.10-dev; then
      echo "Python 3.10 installed successfully!"
      echo "You can now create a new venv with: python3.10 -m venv venv_py310"
      echo "Then activate it with: source venv_py310/bin/activate"
    else
      echo "Failed to install Python 3.10. You may need to fix repository issues first."
    fi
  fi
fi

if command -v ollama >/dev/null 2>&1; then
  echo "Ollama Service: $(systemctl is-active ollama 2>/dev/null || echo 'Not running')"
fi

echo ""
echo "=== Next Steps ==="
echo "1) If not already activated, activate venv: source venv/bin/activate"
echo "2) Run basic scan: python main.py --scan_mode basic --url http://target --noinput"
echo "3) Start intermediate: python main.py --scan_mode intermediate"
echo "4) Ensure Ollama is running: systemctl status ollama && ollama list"
echo ""
# Ensure chromedriver-autoinstaller is listed in requirements.txt
if ! grep -q "chromedriver-autoinstaller" requirements.txt 2>/dev/null; then
  echo "chromedriver-autoinstaller>=0.6.0" >> requirements.txt
  echo "✅ Added chromedriver-autoinstaller to requirements.txt"
else
  echo "chromedriver-autoinstaller is already listed in requirements.txt"
fi
echo "Bootstrap process completed!"
