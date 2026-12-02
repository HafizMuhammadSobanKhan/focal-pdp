#!/bin/bash
iface=$1
outfile=$2
duration=$3
delay=$4

sleep "$delay"

prev_rxp=$(cat /sys/class/net/$iface/statistics/rx_packets)
prev_txp=$(cat /sys/class/net/$iface/statistics/tx_packets)
prev_rxb=$(cat /sys/class/net/$iface/statistics/rx_bytes)
prev_txb=$(cat /sys/class/net/$iface/statistics/tx_bytes)

end=$((SECONDS+duration))

echo "timestamp,iface,rx_pps,tx_pps,rx_mbps,tx_mbps" > "$outfile"

while [ $SECONDS -lt $end ]; do
    sleep 1
    now=$(date +%s)
    rxp=$(cat /sys/class/net/$iface/statistics/rx_packets)
    txp=$(cat /sys/class/net/$iface/statistics/tx_packets)
    rxb=$(cat /sys/class/net/$iface/statistics/rx_bytes)
    txb=$(cat /sys/class/net/$iface/statistics/tx_bytes)

    rxp_delta=$((rxp-prev_rxp))
    txp_delta=$((txp-prev_txp))
    rxb_delta=$((rxb-prev_rxb))
    txb_delta=$((txb-prev_txb))

    # Compute Mbps with bc (avoids awk newline problem)
    rx_mbps=$(echo "scale=2; ($rxb_delta * 8) / 1000000" | bc)
    tx_mbps=$(echo "scale=2; ($txb_delta * 8) / 1000000" | bc)

    # Ensure commas only between values, not spaces
    echo "$now,$iface,$rxp_delta,$txp_delta,$rx_mbps,$tx_mbps" >> "$outfile"

    prev_rxp=$rxp
    prev_txp=$txp
    prev_rxb=$rxb
    prev_txb=$txb
done

