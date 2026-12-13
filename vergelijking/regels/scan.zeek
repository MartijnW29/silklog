# Navolging van het oude Zeek-script policy/misc/scan.zeek (verwijderd na Zeek 3.x),
# met dezelfde standaardwaarden: Port_Scan bij 15 unieke poorten binnen 5 minuten.
# Bron van de waarden: https://github.com/zeek/zeek/blob/release/3.0/scripts/policy/misc/scan.zeek
@load base/frameworks/sumstats
@load base/frameworks/notice
module Scan;
export {
    redef enum Notice::Type += { Port_Scan };
    const port_scan_interval = 5min &redef;
    const port_scan_threshold = 15.0 &redef;
}
event zeek_init()
    {
    local r1 = SumStats::Reducer($stream="scan.port.fail", $apply=set(SumStats::UNIQUE));
    SumStats::create([$name="port-scan", $epoch=port_scan_interval, $reducers=set(r1),
        $threshold_val(key: SumStats::Key, result: SumStats::Result) = { return result["scan.port.fail"]$unique + 0.0; },
        $threshold=port_scan_threshold,
        # Zonder epoch_result reset SumStats (Zeek 9, non-cluster.zeek) het venster nooit; dan telt
        # het voor altijd door. Lege functie = echt venster van 5 minuten.
        $epoch_result(ts: time, key: SumStats::Key, result: SumStats::Result) = { },
        $threshold_crossed(key: SumStats::Key, result: SumStats::Result) = {
            local side = split_string(key$str, /\//);
            NOTICE([$note=Port_Scan, $src=key$host,
                    $msg=fmt("%s scande minstens %d unieke poorten van %s in %s", key$host, result["scan.port.fail"]$unique, key$str, port_scan_interval),
                    $identifier=cat(key)]);
        }]);
    }
function add_sumstats(c: connection)
    {
    SumStats::observe("scan.port.fail", [$host=c$id$orig_h, $str=cat(c$id$resp_h)], [$str=cat(c$id$resp_p)]);
    }
function is_failed_conn(c: connection): bool
    {
    return (c$orig$state == TCP_SYN_SENT && c$resp$state == TCP_RESET) || c$orig$state == TCP_SYN_SENT;
    }
event connection_attempt(c: connection) { if ( "H" !in c$history ) add_sumstats(c); }
event connection_rejected(c: connection) { if ( "S" in c$history ) add_sumstats(c); }
event connection_reset(c: connection) { if ( is_failed_conn(c) ) add_sumstats(c); }
