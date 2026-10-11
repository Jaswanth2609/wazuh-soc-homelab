# Git Commands — Initialize and Push wazuh-soc-homelab
# Run these from: /home/aureliodeluca/AGY/wazuh-soc-homelab/

# 1. Initialize the repo
git init

# 2. Configure identity (if not already set globally)
git config user.name "Jaswanth"
git config user.email "YOUR_EMAIL@example.com"

# 3. Stage all files
git add -A

# 4. Initial commit
git commit -m "Phase 1: Wazuh SOC homelab — 5 attack simulations, 60% detection coverage"

# 5. Create the GitHub repo (requires GitHub CLI — 'gh')
#    If you don't have gh, create the repo manually on github.com first.
gh repo create wazuh-soc-homelab --public --source=. --description "SOC homelab: Wazuh SIEM/XDR detecting simulated attacks (SSH/RDP brute force, Mimikatz, EICAR, Nmap)" --push

# --- OR if you created the repo manually on GitHub: ---
# git remote add origin https://github.com/YOUR_USERNAME/wazuh-soc-homelab.git
# git branch -M main
# git push -u origin main
