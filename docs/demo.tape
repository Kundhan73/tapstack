# Records docs/demo.gif with https://github.com/charmbracelet/vhs
Output docs/demo.gif
Set Shell bash
Set FontSize 15
Set Width 1180
Set Height 640
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Set Framerate 20

Hide
Type `. scripts/net.sh; net_up; export PATH=$PWD/build:$PATH PS1='\[\e[1;32m\]#\[\e[0m\] '; clear` Enter
Sleep 1s
Show

Type "tapstack -t /tmp/cwnd.csv serve &" Enter
Sleep 1200ms
Type "ping -c 3 -i 0.3 10.0.0.2                # answered by tapstack, not the kernel" Enter
Sleep 2500ms
Type "curl http://10.0.0.2/" Enter
Sleep 1500ms
Type "to_client delay 10ms loss 5%; to_stack delay 10ms loss 5%        # now a bad network" Enter
Sleep 1200ms
Type "client ping -c 100 -i 0.02 -q 10.0.0.2 | grep loss" Enter
Wait+Screen@20s /100 packets transmitted/
Sleep 1500ms
Type "client curl -s http://10.0.0.2/bytes/1000000 | sha256sum; tapstack pattern 1000000 | sha256sum" Enter
Wait+Screen@40s /[0-9a-f]{64}  -\s+[0-9a-f]{64}  -/
Sleep 2500ms
Type "head -1 /tmp/cwnd.csv; grep -v ',ack$' /tmp/cwnd.csv | tail -n 6   # congestion control at work" Enter
Sleep 2500ms
Type "kill %1" Enter
Sleep 4s
