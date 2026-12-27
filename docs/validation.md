# Detection validation

All 12 rules raised their alert in a lab run on 27 December 2026
(Windows host and Kali VM).

Run only on machines you own. Keep the server and the relevant agent running,
then check the Alerts page. Fill in the result column honestly.
"Kali" commands run on Kali, "Win" commands in an Administrator PowerShell.

| Rule | Trigger | Result |
|---|---|---|
| NG-001 SSH brute force | Kali: twice, 3 wrong passwords: `ssh -o PreferredAuthentications=password wronguser@127.0.0.1` | Passed |
| NG-002 Windows failures | Win: `net user noxtest * /add`, then 5 times `runas /user:$env:COMPUTERNAME\noxtest cmd` with a wrong password | Passed |
| NG-003 Success after failures | Kali: `ssh -o PreferredAuthentications=password $USER@127.0.0.1` with 3 wrong passwords, run again with the right one, then `exit` | Passed |
| NG-004 Added to Administrators | Win: `net localgroup Administrators noxtest /add`, then `net user noxtest /delete` | Passed |
| NG-005 New local user | Kali: `sudo useradd noxlab`, then `sudo userdel noxlab` | Passed |
| NG-006 Suspicious PowerShell | Win: `powershell -Command "[Convert]::FromBase64String('bm94')"` | Passed |
| NG-007 Port scan | Add the firewall log rule (README). Win: `.venv\Scripts\python.exe scripts\port_scan.py --target <KALI_IP>` | Passed |
| NG-008 One source, many failures | Kali: the NG-001 command 4 times within 5 minutes | Passed |
| NG-009 Event volume | Kali: `for i in $(seq 1 600); do logger -p auth.info "noxguard volume test $i"; done` | Passed |
| NG-010 Agent disconnected | Stop an agent for 3 minutes | Passed |
| NG-011 Failed sudo | Kali: `sudo -k; sudo true` with wrong passwords | Passed |
| NG-012 Sensitive sudo command | Raised by the NG-005 test | Passed |

Always delete the test accounts afterwards.
