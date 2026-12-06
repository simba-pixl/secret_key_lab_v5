# run inside ~/crypto-lab/task2
KEY=$(awk '/^key/{print $3}' notes.txt)
IV=$(awk '/^iv/{print $3}' notes.txt)
for c in aes-128-cbc aes-128-cfb aes-128-ofb aes-128-ctr aes-128-ecb; do
  echo "=== $c"
  openssl enc -d -$c -in message.enc -K $KEY -iv $IV 2>&1 | head -c 200 | cat -v
  echo
done
