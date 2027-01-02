use cipher::{BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac as _};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = "1.4.5";
const PROBE_CACHE_SECS: u64 = 4*60*60; // 探测结果缓存 4 小时（全量探测与合并选线共用）
type Cfg = HashMap<String, String>;

fn defaults() -> Vec<(&'static str, &'static str)> {
    vec![
        ("ENABLED","1"),("OPERATOR","unicom"),("USERID",""),("PASS",""),("STBID",""),("MAC",""),("STB_IP",""),
        ("UPSTREAM_IFACE","eth0"),("MULTICAST_IFACE",""),("MCAST_IFACE",""),("FCC_IFACE",""),("RTSP_IFACE",""),("LISTEN","0.0.0.0"),("PORT","7090"),
        ("TOKEN",""),("ADMIN_USER","admin"),("ADMIN_PASS",""),("LAN_EXEMPT","1"),
        ("LIVE_MODE","builtin"),("CATCHUP_MODE","builtin"),("RTP2HTTPD_PORT","5140"),
        ("FALLBACK_RTP2HTTPD","1"),("MERGE_CHANNELS","1"),("SYMBOLIC_PLAY","0"),("TOKEN_MODE","content"),
        // rtp2httpd-style relay tuning (builtin relay only; rtp2httpd mode keeps its own)
        ("MAX_CLIENTS","10"),("WORKERS","2"),("UDP_RCVBUF_SIZE","4194304"),
        ("BUFFER_POOL_MAX_SIZE","8388608"),("ZEROCOPY","1"),("MCAST_REJOIN_INTERVAL","0"),
        ("LOG_LEVEL","info"),
        ("LOGO_BASE","https://epg.112114.xyz/logo"),
        ("AUTH_SRV","http://210.13.0.147:8080"),("EPG_SRV","http://210.13.21.3"),
        ("UIOS_SRV","http://61.135.97.36:33200"),
        ("EPG_DAYS_BEFORE","7"),("EPG_DAYS_AFTER","1"),
        ("PP_EPG_URL","https://epg.163189.xyz/pp.xml"),
        ("DATA_DIR","/var/lib/iptv-gateway"),("IMPORT_M3U","/etc/iptv-gateway/multicast.m3u"),("BACKUP_M3U_URL",""),
    ]
}
fn config_path() -> String { std::env::var("BJ_IPTV_CONFIG").unwrap_or_else(|_| "/etc/iptv-gateway/iptv-gateway.conf".into()) }
fn load_config() -> Cfg {
    let mut cfg: Cfg = defaults().into_iter().map(|(k,v)|(k.into(),v.into())).collect();
    if let Ok(text) = std::fs::read_to_string(config_path()) {
        for raw in text.lines() {
            let raw = raw.trim();
            if raw.is_empty() || raw.starts_with('#') { continue; }
            if let Some((k,v)) = raw.split_once('=') {
                cfg.insert(k.trim().into(), v.trim().trim_matches('"').trim_matches('\'').into());
            }
        }
        // TOKEN_MODE and SYMBOLIC_PLAY are independent: token mode only
        // decides where the token sits in the subscription URL, symbolic
        // play only decides the channel URL form. Neither derives the other.
        if cfg.get("TOKEN_MODE").map(|v|v.as_str())!=Some("link") {
            cfg.insert("TOKEN_MODE".into(), "content".into());
        }
    }
    cfg
}
fn save_config(cfg: &Cfg) {
    let path = config_path();
    if let Some(d) = std::path::Path::new(&path).parent() { let _ = std::fs::create_dir_all(d); }
    let mut lines = vec!["# iptv-gateway configuration -- contains secrets, keep chmod 600".to_string()];
    let order: Vec<&str> = defaults().iter().map(|x|x.0).collect();
    for k in &order { lines.push(format!("{}={}", k, cfg.get(*k).cloned().unwrap_or_default())); }
    let mut extra: Vec<_> = cfg.keys().filter(|k| !order.contains(&k.as_str())).collect();
    extra.sort();
    for k in extra { lines.push(format!("{}={}", k, cfg[k])); }
    let tmp = format!("{}.tmp", path);
    if std::fs::write(&tmp, lines.join("\n")+"\n").is_ok() {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::rename(&tmp, &path);
    }
}
// Symbolic play switch, independent of TOKEN_MODE. Explicit
// ?symbolic=1/0 per request wins over the saved setting.
fn symbolic_enabled(cfg:&Cfg,explicit:Option<bool>)->bool{
    explicit.unwrap_or_else(||cfg.get("SYMBOLIC_PLAY").map(|v|v=="1").unwrap_or(false))
}
fn cfg_int(cfg:&Cfg,k:&str,d:i64)->i64{ cfg.get(k).and_then(|v|v.parse().ok()).unwrap_or(d) }
// Per-traffic upstream interface: empty = follow UPSTREAM_IFACE.
// MCAST_IFACE falls back to legacy MULTICAST_IFACE for old configs.
fn cfg_iface(cfg:&Cfg,key:&str)->String{
    if let Some(v)=cfg.get(key){ let v=v.trim(); if !v.is_empty(){ return v.into(); } }
    if key=="MCAST_IFACE"{
        if let Some(v)=cfg.get("MULTICAST_IFACE"){ let v=v.trim(); if !v.is_empty(){ return v.into(); } }
    }
    cfg.get("UPSTREAM_IFACE").cloned().unwrap_or_default()
}
fn list_ifaces()->Vec<String>{
    let mut out:Vec<String>=std::fs::read_dir("/sys/class/net").map(|rd|rd.filter_map(|e|e.ok())
        .map(|e|e.file_name().to_string_lossy().into_owned()).filter(|n|n!="lo").collect()).unwrap_or_default();
    out.sort(); out
}
fn valid_iface_name(v:&str)->bool{
    v.is_empty()||(v.len()<=15&&v.chars().all(|c|c.is_ascii_alphanumeric()||"._-".contains(c)))
}
fn cfg_enabled(cfg:&Cfg)->bool{ !matches!(cfg.get("ENABLED").map(|s|s.trim().to_lowercase()).as_deref(), Some("0"|"false"|"no"|"off"|"")) }
fn now_s()->u64{ SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).unwrap_or(0) }

static LOGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static LOG_LEVEL: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(2); // 0 error 1 warn 2 info 3 debug
fn set_log_level(cfg:&Cfg){
    let v=match cfg.get("LOG_LEVEL").map(|s|s.trim().to_lowercase()).as_deref(){
        Some("error")=>0,Some("warn")=>1,Some("debug")=>3,_=>2};
    LOG_LEVEL.store(v,Ordering::Relaxed);
}
fn log_at(level:u8,msg:&str){
    if level>LOG_LEVEL.load(Ordering::Relaxed){return;}
    log(msg);
}
fn log_error(msg:&str){ log_at(0,msg); }
fn log_warn(msg:&str){ log_at(1,msg); }
fn log_debug(msg:&str){ log_at(3,msg); }
// Logs persist locally for 7 days: DATA_DIR/logs/iptv-gateway-YYYY-MM-DD.log,
// one file per day, older than 7 days (incl. today) pruned on startup and
// on day rollover. Restart reloads the tail so the Web page still shows it.
const LOG_RETAIN_DAYS: i64 = 7;
static LOG_DIR: Mutex<Option<String>> = Mutex::new(None);
static LOG_PRUNED_DAY: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
fn days_from_civil(y:i64,m:i64,d:i64)->i64{ // Howard Hinnant algorithm
    let y=if m<=2{y-1}else{y}; let era=if y>=0{y}else{y-399}/400;
    let yoe=y-era*400; let mp=(m+9)%12; let doy=(153*mp+2)/5+d-1;
    era*146097+yoe*365+yoe/4-yoe/100+doy-719468
}
fn log_file_day(name:&str)->Option<i64>{
    let s=name.strip_prefix("iptv-gateway-")?.strip_suffix(".log")?;
    let p:Vec<&str>=s.split('-').collect(); if p.len()!=3{return None;}
    Some(days_from_civil(p[0].parse().ok()?,p[1].parse().ok()?,p[2].parse().ok()?))
}
fn prune_logs(dir:&str,today:i64){
    if let Ok(rd)=std::fs::read_dir(dir){ for e in rd.flatten(){
        if let Some(day)=log_file_day(&e.file_name().to_string_lossy()){
            if today-day>=LOG_RETAIN_DAYS{ let _=std::fs::remove_file(e.path()); } } } }
}
fn init_log_file(cfg:&Cfg){
    // musl localtime ignores /etc/TZ unless TZ env is set (procd does not
    // set it): without this log times/dates are UTC, 8h behind Beijing.
    if std::env::var_os("TZ").is_none(){
        if let Ok(tz)=std::fs::read_to_string("/etc/TZ"){
            let tz=tz.trim(); if !tz.is_empty(){ std::env::set_var("TZ",tz); unsafe{ libc::tzset(); } } }
    }
    let base=cfg.get("DATA_DIR").cloned().unwrap_or_else(||"/var/lib/iptv-gateway".into());
    let dir=format!("{}/logs",base);
    if std::fs::create_dir_all(&dir).is_err(){ return; }
    let t=now_s() as i64; let mut tm:libc::tm=unsafe{std::mem::zeroed()};
    unsafe{ libc::localtime_r(&t,&mut tm); }
    let today=days_from_civil(tm.tm_year as i64+1900,tm.tm_mon as i64+1,tm.tm_mday as i64);
    prune_logs(&dir,today);
    LOG_PRUNED_DAY.store(today,Ordering::Relaxed);
    // reload tail (last 1000 lines across retained files) for Web display
    let mut names:Vec<String>=std::fs::read_dir(&dir).map(|rd|rd.flatten()
        .map(|e|e.file_name().to_string_lossy().into_owned())
        .filter(|n|log_file_day(n).is_some()).collect()).unwrap_or_default();
    names.sort();
    let mut rows:Vec<String>=Vec::new();
    for n in &names{ if let Ok(s)=std::fs::read_to_string(format!("{}/{}",dir,n)){
        rows.extend(s.lines().map(|l|l.to_string())); } }
    let n=rows.len(); if n>1000{ rows.drain(..n-1000); }
    if let Ok(mut g)=LOGS.lock(){ *g=rows; }
    if let Ok(mut g)=LOG_DIR.lock(){ *g=Some(dir); }
}
fn log(msg: &str) {
    let t = now_s() as i64;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&t, &mut tm); }
    let date=format!("{:04}-{:02}-{:02}",tm.tm_year+1900,tm.tm_mon+1,tm.tm_mday);
    let line = format!("{} {:02}:{:02}:{:02} {}", date, tm.tm_hour, tm.tm_min, tm.tm_sec, msg);
    if let Ok(mut g) = LOGS.lock() { g.push(line.clone()); let n=g.len(); if n>1000 { g.drain(..n-1000); } }
    if let Ok(g)=LOG_DIR.lock(){ if let Some(dir)=g.as_ref(){
        let today=days_from_civil(tm.tm_year as i64+1900,tm.tm_mon as i64+1,tm.tm_mday as i64);
        if LOG_PRUNED_DAY.swap(today,Ordering::Relaxed)!=today{ prune_logs(dir,today); }
        if let Ok(mut f)=std::fs::OpenOptions::new().create(true).append(true)
            .open(format!("{}/iptv-gateway-{}.log",dir,date)){
            let _=writeln!(f,"{}",line); }
    } }
    eprintln!("{}", line);
}

static ACTIVE_STREAMS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
struct StreamGuard;
impl Drop for StreamGuard{ fn drop(&mut self){ ACTIVE_STREAMS.fetch_sub(1,Ordering::SeqCst); } }
fn acquire_stream(cfg:&Cfg)->Option<StreamGuard>{
    let max=cfg_int(cfg,"MAX_CLIENTS",10);
    if max<=0{ ACTIVE_STREAMS.fetch_add(1,Ordering::SeqCst); return Some(StreamGuard); }
    loop{
        let cur=ACTIVE_STREAMS.load(Ordering::SeqCst);
        if cur>=max as usize{ return None; }
        if ACTIVE_STREAMS.compare_exchange(cur,cur+1,Ordering::SeqCst,Ordering::SeqCst).is_ok(){
            log_debug(&format!("stream acquired {}/{}",cur+1,max));
            return Some(StreamGuard);
        }
    }
}
// ---- builtin relay statistics (IPTV Gateway's own status data) ----
// Every builtin stream (live multicast / symbolic play / RTSP catchup)
// registers a ClientStat; the admin status card reads these, never
// rtp2httpd. Totals live for the process lifetime, so cumulative
// traffic keeps counting after clients disconnect.
struct ClientStat{
    id:u64, client:String, service:Mutex<String>, state:Mutex<String>,
    started:Instant, bytes:AtomicU64, queue:AtomicU64, queue_cap:AtomicU64, queue_peak:AtomicU64, dropped:AtomicU64,
    kill:AtomicBool,
    sample:Mutex<(Instant,u64)>,
}
static RELAY_CLIENTS: Mutex<Vec<Arc<ClientStat>>> = Mutex::new(Vec::new());
static RELAY_NEXT_ID: AtomicU64 = AtomicU64::new(1);
static RELAY_TOTAL_BYTES: AtomicU64 = AtomicU64::new(0);
static RELAY_SEND_CALLS: AtomicU64 = AtomicU64::new(0);
static RELAY_EAGAIN: AtomicU64 = AtomicU64::new(0);
static RELAY_BATCHES: AtomicU64 = AtomicU64::new(0);
static ACTIVE_REQUESTS: AtomicUsize = AtomicUsize::new(0);
// Recently disconnected clients (newest first, capped) for the
// status page's 显示已断开连接 toggle.
static RELAY_DISCONNECTED: Mutex<Vec<Value>> = Mutex::new(Vec::new());
struct ClientGuard(Arc<ClientStat>);
impl Drop for ClientGuard{
    fn drop(&mut self){
        if let Ok(mut v)=RELAY_CLIENTS.lock(){ v.retain(|c|c.id!=self.0.id); }
        let c=&self.0;
        if let Ok(mut h)=RELAY_DISCONNECTED.lock(){
            h.insert(0,json!({
                "id":c.id,
                "clientAddr":c.client,
                "serviceUrl":c.service.lock().map(|v|v.clone()).unwrap_or_default(),
                "state":"已断开",
                "durationMs":c.started.elapsed().as_millis() as u64,
                "currentBandwidth":0,
                "bytesSent":c.bytes.load(Ordering::Relaxed),
                "queueBytes":c.queue.load(Ordering::Relaxed),
                "queueCap":c.queue_cap.load(Ordering::Relaxed),
                "queuePeakBytes":c.queue_peak.load(Ordering::Relaxed),
                "droppedBytes":c.dropped.load(Ordering::Relaxed),
            }));
            h.truncate(20);
        }
    }
}
fn register_client(client:&str,service:&str,state:&str)->(Arc<ClientStat>,ClientGuard){
    let stat=Arc::new(ClientStat{
        id:RELAY_NEXT_ID.fetch_add(1,Ordering::SeqCst),
        client:client.to_string(),
        service:Mutex::new(service.to_string()),
        state:Mutex::new(state.to_string()),
        started:Instant::now(),
        bytes:AtomicU64::new(0),queue:AtomicU64::new(0),queue_cap:AtomicU64::new(0),queue_peak:AtomicU64::new(0),dropped:AtomicU64::new(0),
        kill:AtomicBool::new(false),
        sample:Mutex::new((Instant::now(),0)),
    });
    RELAY_CLIENTS.lock().unwrap().push(stat.clone());
    let guard=ClientGuard(stat.clone());
    (stat,guard)
}
// Connection service label: channel name on first line, network
// address below it (Web page renders the two lines separately).
fn service_label(name:&str,multicast:&str)->String{
    let m=multicast.trim().trim_start_matches('@');
    if name.is_empty(){ format!("udp://{}",m) }
    else if m.is_empty(){ name.to_string() }
    else{ format!("{}\nudp://{}",name,m) }
}
// Device name/icon via IconHub: client IP -> MAC (/proc/net/arp,
// DHCP leases) -> name (/etc/iconhub/meta.json) + icon
// (/etc/iconhub/icons/<MAC>.webp). Unknown device: name empty,
// page shows IP only. Cached 60s (status page polls).
fn norm_mac(s:&str)->String{
    let m:String=s.chars().filter(|c|c.is_ascii_hexdigit()).collect::<String>().to_uppercase();
    if m.len()==12&&m!="000000000000"&&m!="FFFFFFFFFFFF"{m}else{String::new()}
}
fn parse_ip_mac(arp:&str,leases:&str)->HashMap<String,String>{
    let mut out=HashMap::new();
    for line in leases.lines(){
        let f:Vec<&str>=line.split_whitespace().collect();
        if f.len()>=3{ let m=norm_mac(f[1]); if !m.is_empty(){out.insert(f[2].into(),m);} }
    }
    for line in arp.lines().skip(1){
        let f:Vec<&str>=line.split_whitespace().collect();
        if f.len()>=4{ let m=norm_mac(f[3]); if !m.is_empty(){out.insert(f[0].into(),m);} }
    }
    out
}
static DEVICE_CACHE: Mutex<Option<(Instant,HashMap<String,String>,HashMap<String,String>)>> = Mutex::new(None);
fn device_info(ip:&str)->(String,String){
    let ip=ip.split(':').next().unwrap_or(ip);
    let mut cache=DEVICE_CACHE.lock().unwrap();
    if cache.as_ref().map(|c|c.0.elapsed()>Duration::from_secs(60)).unwrap_or(true){
        let arp=std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
        let leases=std::fs::read_to_string("/tmp/dhcp.leases").unwrap_or_default();
        let mut names:HashMap<String,String>=HashMap::new();
        for line in leases.lines(){
            let f:Vec<&str>=line.split_whitespace().collect();
            if f.len()>=4&&f[3]!="*"{ let m=norm_mac(f[1]); if !m.is_empty(){names.insert(m,f[3].into());} }
        }
        names.extend(std::fs::read_to_string("/etc/iconhub/meta.json").ok()
            .and_then(|s|serde_json::from_str::<HashMap<String,String>>(&s).ok())
            .unwrap_or_default().into_iter().map(|(k,v)|(norm_mac(&k),v)).filter(|(k,_)|!k.is_empty()));
        *cache=Some((Instant::now(),parse_ip_mac(&arp,&leases),names));
    }
    let (_,ip_mac,names)=cache.as_ref().unwrap();
    let mac=ip_mac.get(ip).cloned().unwrap_or_default();
    let name=names.get(&mac).cloned().unwrap_or_default();
    (name,mac)
}
fn device_icon_path(mac:&str)->Option<std::path::PathBuf>{
    let m=norm_mac(mac); if m.is_empty(){return None;}
    for ext in ["webp","png","jpg","jpeg"]{
        let p=std::path::PathBuf::from(format!("/etc/iconhub/icons/{}.{}",m,ext));
        if p.is_file(){return Some(p);}
    } None
}
fn stat_sent(stat:&ClientStat,n:u64){
    stat.bytes.fetch_add(n,Ordering::Relaxed);
    RELAY_TOTAL_BYTES.fetch_add(n,Ordering::Relaxed);
}
// Record one send call (write_all / sendfile segment) and its outcome.
fn stat_send<T>(stat:&ClientStat,n:u64,r:std::io::Result<T>)->std::io::Result<T>{
    RELAY_SEND_CALLS.fetch_add(1,Ordering::Relaxed);
    match &r{
        Ok(_)=>stat_sent(stat,n),
        Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>{
            RELAY_EAGAIN.fetch_add(1,Ordering::Relaxed);
        }
        Err(_)=>{}
    }
    r
}
// Bytes/sec since the previous status poll (page polls every 2s).
fn stat_bandwidth(stat:&ClientStat)->f64{
    let now=Instant::now();
    let bytes=stat.bytes.load(Ordering::Relaxed);
    let mut sample=stat.sample.lock().unwrap();
    let dt=now.duration_since(sample.0).as_secs_f64();
    let rate=if dt>=0.2{ bytes.saturating_sub(sample.1) as f64/dt }else{ 0.0 };
    if dt>=0.2{ *sample=(now,bytes); }
    rate
}
fn cfg_zerocopy(cfg:&Cfg)->bool{ cfg.get("ZEROCOPY").map(|s|s!="0").unwrap_or(true) }
// Tune a long-lived stream socket: Nagle coalescing of 1316-byte TS writes
// against delayed ACKs makes delivery arrive in clusters (visible as
// stutter on Wi-Fi players), and the default send buffer is small for
// absorbing Wi-Fi retransmission stalls.
fn tune_stream_socket(stream:&TcpStream){
    let _=stream.set_nodelay(true);
    unsafe{
        let fd=stream.as_raw_fd();
        let buf:libc::c_int=256*1024; // msd_lite 256-512KB; 256KB halves the zerocopy in-flight page window vs 512KB
        libc::setsockopt(fd,libc::SOL_SOCKET,libc::SO_SNDBUF,&buf as *const _ as *const libc::c_void,4);
    }
}
fn write_chunk(stream:&mut TcpStream,data:&[u8])->std::io::Result<()>{
    // RTSP catchup has no ring file to sendfile from; plain write.
    stream.write_all(data)
}
// sendfile(2) one ring segment: kernel sends page-cache pages directly,
// no user-page pinning and no error-queue completion (unlike MSG_ZEROCOPY,
// which stuttered on the router with 64KB batches). Loops on partial sends.
fn sendfile_all(stream:&TcpStream,file_fd:i32,mut offset:i64,mut count:usize)->std::io::Result<()>{
    while count>0{
        let n=unsafe{ libc::sendfile(stream.as_raw_fd(),file_fd,&mut offset,count) };
        if n>0{ count-=n as usize; continue; }
        if n==0{ return Err(std::io::Error::new(std::io::ErrorKind::WriteZero,"sendfile returned 0")); }
        let e=std::io::Error::last_os_error();
        if e.kind()==std::io::ErrorKind::Interrupted{ continue; }
        return Err(e);
    }
    Ok(())
}
fn is_private(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => v.is_private() || v.is_loopback() || v.is_link_local(),
        Ok(IpAddr::V6(v)) => v.is_loopback(),
        Err(_) => false,
    }
}
fn pct_encode(s:&str)->String{
    let mut o=String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b,b'-'|b'_'|b'.'|b'~') { o.push(b as char); }
        else { o.push_str(&format!("%{:02X}",b)); }
    } o
}
fn pct_decode(s:&str)->String{
    let b=s.as_bytes(); let mut o=Vec::new(); let mut i=0;
    while i<b.len() {
        if b[i]==b'%' && i+2<b.len() {
            if let Ok(v)=u8::from_str_radix(&s[i+1..i+3],16){ o.push(v); i+=3; continue; }
        }
        o.push(if b[i]==b'+'{b' '}else{b[i]}); i+=1;
    }
    String::from_utf8_lossy(&o).into_owned()
}
fn xml_escape(s:&str)->String{ s.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;") }

fn iface_ipv4(iface:&str)->String{
    if iface.is_empty(){return String::new();}
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd<0 { return String::new(); }
        let mut req: libc::ifreq = std::mem::zeroed();
        let name = iface.as_bytes();
        for (i,&c) in name.iter().take(15).enumerate(){ req.ifr_name[i]=c as libc::c_char; }
        let r = libc::ioctl(fd, libc::SIOCGIFADDR as _, &mut req);
        libc::close(fd);
        if r!=0 { return String::new(); }
        let sin = &*(&req.ifr_ifru as *const _ as *const libc::sockaddr_in);
        Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)).to_string()
    }
}
fn bind_device_fd(fd:i32, iface:&str){
    if iface.is_empty(){return;}
    unsafe {
        let mut name = iface.as_bytes().to_vec(); name.push(0);
        libc::setsockopt(fd, libc::SOL_SOCKET, 25 /*SO_BINDTODEVICE*/,
            name.as_ptr() as *const libc::c_void, name.len() as libc::socklen_t);
    }
}
fn connect_bound(host:&str, port:u16, timeout:Duration, iface:&str) -> std::io::Result<TcpStream> {
    connect_bound_force(host,port,timeout,iface,false)
}
fn connect_bound_force(host:&str, port:u16, timeout:Duration, iface:&str, force:bool) -> std::io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    let mut last=None;
    for a in addrs {
        unsafe {
            let fd = libc::socket(if a.is_ipv4(){libc::AF_INET}else{libc::AF_INET6}, libc::SOCK_STREAM, 0);
            if fd<0 { continue; }
            if force||!is_private(&a.ip().to_string()) { bind_device_fd(fd, iface); }
            let tv = libc::timeval{ tv_sec: timeout.as_secs() as i64, tv_usec: 0 };
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, &tv as *const _ as *const libc::c_void, std::mem::size_of::<libc::timeval>() as u32);
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void, std::mem::size_of::<libc::timeval>() as u32);
            let (addr, len): (libc::sockaddr_storage, libc::socklen_t) = match a {
                SocketAddr::V4(v4) => {
                    let mut sin: libc::sockaddr_in = std::mem::zeroed();
                    sin.sin_family = libc::AF_INET as u16;
                    sin.sin_port = v4.port().to_be();
                    sin.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
                    (std::mem::transmute_copy(&sin), std::mem::size_of::<libc::sockaddr_in>() as u32)
                }
                SocketAddr::V6(v6) => {
                    let mut sin: libc::sockaddr_in6 = std::mem::zeroed();
                    sin.sin6_family = libc::AF_INET6 as u16;
                    sin.sin6_port = v6.port().to_be();
                    sin.sin6_addr.s6_addr = v6.ip().octets();
                    (std::mem::transmute_copy(&sin), std::mem::size_of::<libc::sockaddr_in6>() as u32)
                }
            };
            if libc::connect(fd, &addr as *const _ as *const libc::sockaddr, len) == 0 {
                let stream = TcpStream::from_raw_fd(fd);
                let _=stream.set_read_timeout(Some(timeout));
                let _=stream.set_write_timeout(Some(timeout));
                return Ok(stream);
            }
            last=Some(std::io::Error::last_os_error());
            libc::close(fd);
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::Other,"connect failed")))
}
use std::os::unix::io::FromRawFd;

// ---- minimal HTTP client (operator http + cookies) ----
#[derive(Clone,Default)]
struct HttpClient { cookies: Arc<Mutex<HashMap<String,String>>> }
struct UrlParts{ host:String, port:u16, path:String }
fn parse_url(url:&str)->Option<UrlParts>{
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') { Some(i)=>(&rest[..i], &rest[i..]), None=>(rest,"/") };
    let (host,port)=match authority.rsplit_once(':'){ Some((h,p)) if p.chars().all(|c|c.is_ascii_digit())=>(h.to_string(),p.parse().ok()?), _=>(authority.to_string(),80)};
    Some(UrlParts{host,port,path:path.to_string()})
}
impl HttpClient {
    fn post_json(&self, url:&str, body:&Value, headers:&[(&str,&str)], iface:&str, timeout:u64)->Result<String,String>{
        let u=parse_url(url).ok_or("bad url")?;
        let mut s=connect_bound(&u.host,u.port,Duration::from_secs(timeout),iface).map_err(|e|e.to_string())?;
        let payload=body.to_string();
        let mut req=format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",u.path,u.host,payload.len());
        for (k,v) in headers{ req.push_str(&format!("{}: {}\r\n",k,v)); }
        if let Ok(c)=self.cookies.lock(){ if !c.is_empty(){ let ck:Vec<_>=c.iter().map(|(k,v)|format!("{}={}",k,v)).collect(); req.push_str(&format!("Cookie: {}\r\n",ck.join("; "))); } }
        req.push_str("\r\n"); req.push_str(&payload);
        s.write_all(req.as_bytes()).map_err(|e|e.to_string())?;
        let mut raw=Vec::new(); s.read_to_end(&mut raw).map_err(|e|e.to_string())?;
        let split=raw.windows(4).position(|w|w==b"\r\n\r\n").unwrap_or(raw.len());
        let head=String::from_utf8_lossy(&raw[..split]).into_owned();
        let body_bytes=&raw[(split+4).min(raw.len())..];
        for line in head.lines().skip(1){
            if let Some((k,v))=line.split_once(':'){
                if k.trim().eq_ignore_ascii_case("set-cookie"){
                    if let Some((n,val))=v.trim().split(';').next().unwrap_or("").split_once('='){
                        if let Ok(mut c)=self.cookies.lock(){ c.insert(n.trim().into(),val.trim().into()); }
                    }
                }
            }
        }
        // chunked decode if needed
        if head.to_lowercase().contains("transfer-encoding: chunked"){
            return Ok(dechunk_bytes(body_bytes));
        }
        Ok(String::from_utf8_lossy(body_bytes).into_owned())
    }
    fn get_text(&self,url:&str,iface:&str,timeout:u64)->Result<String,String>{
        let u=parse_url(url).ok_or("bad url")?;
        let mut s=connect_bound(&u.host,u.port,Duration::from_secs(timeout),iface).map_err(|e|e.to_string())?;
        let req=format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",u.path,u.host);
        s.write_all(req.as_bytes()).map_err(|e|e.to_string())?;
        let mut raw=Vec::new(); s.read_to_end(&mut raw).map_err(|e|e.to_string())?;
        let split=raw.windows(4).position(|w|w==b"\r\n\r\n").unwrap_or(raw.len());
        let head=String::from_utf8_lossy(&raw[..split]).into_owned();
        let body_bytes=&raw[(split+4).min(raw.len())..];
        if head.to_lowercase().contains("transfer-encoding: chunked"){ return Ok(dechunk_bytes(body_bytes)); }
        Ok(String::from_utf8_lossy(body_bytes).into_owned())
    }
}
fn dechunk_bytes(b:&[u8])->String{ let mut out:Vec<u8>=Vec::new(); let mut rest=b;
    loop{
        let Some(nl)=rest.windows(2).position(|w|w==b"\r\n") else{break};
        let Ok(n)=usize::from_str_radix(String::from_utf8_lossy(&rest[..nl]).trim(),16) else{break};
        if n==0{break;}
        let start=nl+2; let end=(start+n).min(rest.len());
        out.extend_from_slice(&rest[start..end]);
        rest=&rest[(end+2).min(rest.len())..];
    }
    String::from_utf8_lossy(&out).into_owned()
}
// ---- channel model ----
#[derive(Clone,Default)]
struct Channel{ id:String,name:String,number:i64,url:String,multicast:String,timeshift:bool,group:String,epg_name:String,fcc:String,logo:String,headers:String }
impl Channel{
    fn to_json(&self)->Value{ json!({"id":self.id,"name":self.name,"number":self.number,"url":self.url,"multicast":self.multicast,"timeshift":self.timeshift,"group":self.group,"epg_name":self.epg_name,"fcc":self.fcc,"logo":self.logo,"headers":self.headers}) }
    fn from_json(v:&Value)->Self{ Channel{
        id:v["id"].as_str().unwrap_or("").into(),name:v["name"].as_str().unwrap_or("").into(),
        number:v["number"].as_i64().unwrap_or(9999),url:v["url"].as_str().unwrap_or("").into(),
        multicast:v["multicast"].as_str().unwrap_or("").into(),timeshift:v["timeshift"].as_bool().unwrap_or(false),
        group:v["group"].as_str().unwrap_or("").into(),epg_name:v["epg_name"].as_str().unwrap_or("").into(),
        fcc:v["fcc"].as_str().unwrap_or("").into(),logo:v["logo"].as_str().unwrap_or("").into(),
        headers:v["headers"].as_str().unwrap_or("").into()} }
}
fn parse_multicast(url:&str)->Option<(String,u16)>{
    let b=url.as_bytes(); let mut i=0;
    while i<b.len(){
        if b[i].is_ascii_digit(){
            let start=i;
            while i<b.len() && (b[i].is_ascii_digit()||b[i]==b'.'||b[i]==b':'){i+=1;}
            let cand=&url[start..i];
            if let Some((ip,port))=cand.rsplit_once(':'){
                if let (Ok(ipv),Ok(p))=(ip.parse::<Ipv4Addr>(),port.parse::<u16>()){
                    if ipv.is_multicast(){ return Some((ip.to_string(),p)); }
                }
            }
        } else { i+=1; }
    } None
}
fn group_of(n:&str)->String{
    if n.contains("CGTN"){return "CGTN".into();}
    if n.contains("4K")||n.contains("超高清")||n.contains("超清"){return if n.contains("卫视"){"4k卫视"}else{"4k超清"}.into();}
    if n.starts_with("CCTV"){return "央视".into();}
    if n.starts_with("BRTV")||n.starts_with("BTV")||n.contains("房山")||n.contains("密云"){return "北京".into();}
    if n.contains("卫视"){return "卫视".into();}
    if n.contains("睛彩"){return "睛彩".into();}
    if ["电影","影院","CHC","星影"].iter().any(|k|n.contains(k)){return "电影".into();}
    if n.contains("剧场"){return "剧场".into();}
    if ["卡通","少儿","动画","早教","好学生","淘Baby"].iter().any(|k|n.contains(k)){return "卡通".into();}
    if n.contains("CETV")||n.contains("教育")||n.contains("国学"){return "教育".into();}
    if n.contains("纪实"){return "纪实".into();}
    if n.contains("旅游"){return "旅游".into();}
    if n.contains("地理"){return "地理".into();}
    if ["体育","足球","台球","高网","武术"].iter().any(|k|n.contains(k)){return "体育".into();}
    "其他".into()
}
fn epg_name(name:&str)->String{
    let mut n=name.trim().to_string();
    if !n.contains("4K") && !n.contains("超高清"){
        for suf in ["高清","标清"]{ if let Some(x)=n.strip_suffix(suf){ n=x.to_string(); } }
    }
    if let Some(rest)=n.strip_prefix("BRTV"){
        n=if rest.starts_with("北京"){rest.to_string()}else{format!("北京{}",rest)};
        if n=="北京北京卫视"{n="北京卫视".into();}
    }
    if let Some(rest)=n.strip_prefix("CCTV-"){ n=format!("CCTV{}",rest); }
    if n=="北京卡酷少儿"{n="卡酷少儿".into();}
    n
}
const RES_SUFFIXES:[(&str,i32);11]=[("4K超高清HDR",60),("4K超高清SDR",55),("4K HDR",55),("4K超高清",50),("4K SDR",50),("超高清HDR",45),("超高清SDR",42),("超高清",40),("4K",50),("高清",30),("标清",10)];
fn channel_base_name(name:&str)->String{
    let mut n=name.trim().to_string();
    for (suf,_) in RES_SUFFIXES{ if let Some(x)=n.strip_suffix(suf){ n=x.to_string(); break; } }
    n.trim_matches(|c|c==' '||c=='-').to_string()
}
fn resolution_rank(name:&str)->i32{ for (suf,r) in RES_SUFFIXES{ if name.trim().ends_with(suf){return r;} } 20 }
fn is_4k(name:&str)->bool{ name.contains("4K")||name.contains("超高清") }
fn quality_label(name:&str)->&'static str{
    if name.contains("HDR"){return if is_4k(name){"4K HDR"}else{"HDR"};}
    if is_4k(name){return "4K";}
    if name.contains("高清"){return "HD";}
    if name.contains("标清"){return "SD";}
    "HD"
}
fn logo_name(c:&Channel)->String{ epg_name(&channel_base_name(&c.name)) }
// Logo policy: local first. Playlist always points at the gateway
// /logo/<name>.png; the handler serves DATA_DIR/logos/<name>.png when
// present, otherwise fetches LOGO_BASE (external) once, caches it
// locally, and serves the cached copy from then on.
fn logo_url(host:&str,port:i64,prefix:&str,c:&Channel)->String{
    let name=logo_name(c);
    if name.is_empty(){return String::new();}
    format!("http://{}:{}{}/logo/{}.png",host,port,prefix,pct_encode(&name))
}
fn valid_logo_name(name:&str)->bool{
    !name.is_empty()&&name.len()<=100&&!name.contains('/')&&!name.contains('\\')
        &&!name.contains("..")&&!name.chars().any(|c|c.is_control())
}
static LOGO_FETCHING: Mutex<Option<HashSet<String>>> = Mutex::new(None);
fn serve_logo(gw:&Arc<Gateway>,stream:&mut TcpStream,cfg:&Cfg,path:&str,cors:&str){
    let raw=pct_decode(path.strip_prefix("/logo/").unwrap_or(""));
    let name=raw.strip_suffix(".png").unwrap_or(&raw).to_string();
    if !valid_logo_name(&name){ return send_text(stream,400,"bad logo name",cors); }
    let dir=format!("{}/logos",cfg.get("DATA_DIR").cloned().unwrap_or_else(||"/var/lib/iptv-gateway".into()));
    let file=format!("{}/{}.png",dir,name);
    let miss=format!("{}/{}.miss",dir,name);
    let cache_hdr=[("Cache-Control","public, max-age=604800")];
    let serve_local=|stream:&mut TcpStream|->bool{
        match std::fs::read(&file){ Ok(b) if !b.is_empty()=>{ send(stream,200,&b,"image/png",&cache_hdr,cors); true } _=>false }
    };
    if serve_local(stream){return;}
    // negative cache: external had no such logo within the last day
    if let Ok(m)=std::fs::metadata(&miss){
        if let Ok(t)=m.modified(){ if t.elapsed().map(|d|d<Duration::from_secs(86400)).unwrap_or(false){
            return send_text(stream,404,"logo not found",cors); } }
    }
    let base=cfg.get("LOGO_BASE").cloned().unwrap_or_default();
    let base=base.trim_end_matches('/');
    if base.is_empty(){ return send_text(stream,404,"logo not found",cors); }
    let url=format!("{}/{}.png",base,pct_encode(&name));
    // single-flight per logo: concurrent first requests wait for the
    // one fetch instead of stampeding the external site
    {
        let mut g=LOGO_FETCHING.lock().unwrap();
        let set=g.get_or_insert_with(HashSet::new);
        if set.contains(&name){
            drop(g);
            for _ in 0..100{ std::thread::sleep(Duration::from_millis(100)); if serve_local(stream){return;} }
            return send(stream,302,b"","text/plain",&[("Location",&url)],cors);
        }
        set.insert(name.clone());
    }
    let fetched=(||->Result<Vec<u8>,String>{
        let resp=ureq::get(&url).set("User-Agent","Mozilla/5.0").timeout(Duration::from_secs(10))
            .call().map_err(|e|e.to_string())?;
        let mut raw=Vec::new();
        resp.into_reader().take(2*1024*1024).read_to_end(&mut raw).map_err(|e|e.to_string())?;
        if raw.len()<8||raw[..4]!=[0x89,b'P',b'N',b'G']{ return Err("not a png".into()); }
        Ok(raw)
    })();
    if let Ok(mut g)=LOGO_FETCHING.lock(){ if let Some(set)=g.as_mut(){ set.remove(&name); } }
    match fetched{
        Ok(bytes)=>{
            let _=std::fs::create_dir_all(&dir);
            let tmp=format!("{}.tmp{}",file,std::process::id());
            if std::fs::write(&tmp,&bytes).is_ok(){ let _=std::fs::rename(&tmp,&file); }
            let _=std::fs::remove_file(&miss);
            log(&format!("logo cached from external: {}",name));
            send(stream,200,&bytes,"image/png",&cache_hdr,cors);
        }
        Err(e)=>{
            log(&format!("logo fetch failed {}: {}",name,e));
            let _=std::fs::create_dir_all(&dir);
            let _=std::fs::write(&miss,b"");
            // external supplement: let the player try the source directly
            send(stream,302,b"","text/plain",&[("Location",&url)],cors);
        }
    }
    let _=gw;
}
fn channel_key(c:&Channel)->String{ if !c.id.is_empty(){c.id.clone()}else{channel_base_name(&c.name)} }
fn merge_channels(channels:&[Channel])->Vec<(Channel,Vec<Channel>)>{
    let mut groups:Vec<(String,Vec<Channel>)>=Vec::new();
    for c in channels{
        if c.multicast.is_empty(){continue;}
        let key=if is_4k(&c.name){format!("4k|{}",if c.id.is_empty(){&c.name}else{&c.id})}else{channel_base_name(&c.name)};
        if let Some(g)=groups.iter_mut().find(|g|g.0==key){ g.1.push(c.clone()); }
        else { groups.push((key,vec![c.clone()])); }
    }
    let mut merged:Vec<(Channel,Vec<Channel>)>=groups.into_iter().map(|(_,mut cands)|{
        cands.sort_by(|a,b| resolution_rank(&b.name).cmp(&resolution_rank(&a.name)).then(a.number.cmp(&b.number)));
        let primary=cands.iter().find(|c|c.timeshift&&!c.id.is_empty()).cloned().unwrap_or_else(||cands[0].clone());
        (primary,cands)
    }).collect();
    merged.sort_by_key(|(_,cands)| cands.iter().map(|c|c.number).min().unwrap_or(9999));
    merged
}
fn normalize_mac(raw:&str)->String{
    let hex:Vec<char>=raw.chars().filter(|c|c.is_ascii_hexdigit()).collect();
    if hex.len()==12{
        (0..6).map(|i|format!("{}{}",hex[2*i],hex[2*i+1]).to_uppercase())
            .collect::<Vec<_>>().join(":")
    }else{ raw.trim().to_string() }
}
fn normalize_channels(raw:&Value)->Vec<Channel>{
    let mut out=Vec::new();
    if let Some(arr)=raw.as_array(){
        for c in arr{
            let name=c["channelName"].as_str().unwrap_or("").trim().to_string();
            let id=match &c["channelID"]{ Value::String(s)=>s.clone(), Value::Number(n)=>n.to_string(), _=>String::new() };
            let url=c["channelURL"].as_str().unwrap_or("").to_string();
            let mcast=parse_multicast(&url);
            let num=c["userChannelID"].as_str().and_then(|s|s.parse().ok()).or_else(||c["userChannelID"].as_i64()).unwrap_or(9999);
            let (mut fcc,mut logo)=(String::new(),String::new());
            if let Some(obj)=c.as_object(){
                for (k,v) in obj{
                    let lk=k.to_lowercase(); let sv=v.as_str().unwrap_or("");
                    if fcc.is_empty()&&lk.contains("fcc"){ if let Some((a,p))=parse_multicast(sv){ fcc=format!("{}:{}",a,p);} }
                    if logo.is_empty()&&["logo","icon","pic"].iter().any(|x|lk.contains(x))&&sv.starts_with("http"){ logo=sv.into(); }
                }
            }
            if fcc.is_empty(){ if let Some(i)=url.find("fcc="){ if let Some((a,p))=parse_multicast(&url[i+4..]){ fcc=format!("{}:{}",a,p);} } }
            let ts=match &c["timeShift"]{ Value::String(s)=>!matches!(s.as_str(),"0"|""|"false"|"False"), Value::Bool(b)=>*b, Value::Number(n)=>n.as_i64()!=Some(0), _=>false };
            out.push(Channel{group:group_of(&name),epg_name:epg_name(&name),id,name,number:num,url,
                multicast:mcast.map(|(a,p)|format!("{}:{}",a,p)).unwrap_or_default(),timeshift:ts,fcc,logo,headers:String::new()});
        }
    }
    out.sort_by(|a,b|a.number.cmp(&b.number).then(a.name.cmp(&b.name)));
    out
}
fn import_m3u(path:&str)->Vec<Channel>{
    let mut out=Vec::new();
    let Ok(text)=std::fs::read_to_string(path) else{return out};
    let (mut name,mut group)=(String::new(),"导入".to_string());
    for ln in text.lines().map(|l|l.trim()){
        if ln.starts_with("#EXTINF"){
            if let Some(i)=ln.find("group-title=\""){ group=ln[i+13..].split('"').next().unwrap_or("导入").into(); }
            name=ln.rsplit(',').next().unwrap_or("").trim().into();
        } else if !ln.is_empty() && !ln.starts_with('#'){
            if let Some((a,p))=parse_multicast(ln){
                out.push(Channel{id:String::new(),name:if name.is_empty(){format!("{}:{}",a,p)}else{name.clone()},
                    number:out.len() as i64+1,url:ln.into(),multicast:format!("{}:{}",a,p),timeshift:false,
                    group:group.clone(),epg_name:epg_name(&name),fcc:String::new(),logo:String::new(),headers:String::new()});
            }
            name=String::new(); group="导入".into();
        }
    } out
}


// ---- backup source （备用源） ----
// User-supplied m3u (file upload or network address, manual refresh
// only) kept in DATA_DIR/backup.m3u. Backup lines are only used when
// every primary (operator) line of the same channel carries no data;
// primary always wins, so a recovered primary is used again on the
// next play. Among backup lines of one channel, higher resolution
// ranks first.
fn backup_match_key(name:&str)->String{
    epg_name(&channel_base_name(name)).chars()
        .filter(|c|!c.is_whitespace()&&*c!='-'&&*c!='_')
        .collect::<String>().to_uppercase()
}
fn backup_rank(name:&str)->i32{
    let r=resolution_rank(name);
    if r!=20{return r;}
    if name.contains("4K")||name.contains("超高清"){50}
    else if name.contains("高清"){30}
    else if name.contains("标清"){10}
    else{20}
}
fn is_http_url(u:&str)->bool{ u.starts_with("http://")||u.starts_with("https://") }
fn parse_backup_m3u(text:&str)->Vec<Channel>{
    let mut out:Vec<Channel>=Vec::new();
    let (mut name,mut tvg_id,mut group)=(String::new(),String::new(),"备用源".to_string());
    let mut headers=String::new(); // "Name: value" lines from #EXTVLCOPT/#KODIPROP
    for ln in text.lines().map(|l|l.trim()){
        if ln.starts_with("#EXTINF"){
            let attr=|k:&str|->String{
                let pat=format!("{}=\"",k);
                ln.find(&pat).map(|i|ln[i+pat.len()..].split('"').next().unwrap_or("").to_string()).unwrap_or_default()
            };
            tvg_id=attr("tvg-id");
            let g=attr("group-title"); if !g.is_empty(){group=g;}
            name=ln.rsplit(',').next().unwrap_or("").trim().into();
            if name.is_empty(){name=attr("tvg-name");}
        }else if ln.starts_with("#EXTVLCOPT:")||ln.starts_with("#KODIPROP:"){
            // e.g. #EXTVLCOPT:http-user-agent=... / http-referrer=...
            //      #KODIPROP:inputstream.adaptive.stream_headers=User-Agent=..&Referer=..
            let opt=ln.splitn(2,':').nth(1).unwrap_or("");
            if let Some((k,v))=opt.split_once('='){
                let k=k.trim().to_lowercase();
                let v=v.trim();
                let push=|headers:&mut String,n:&str,v:&str|{
                    if !v.is_empty(){ if !headers.is_empty(){headers.push('\n');}
                        headers.push_str(&format!("{}: {}",n,v)); } };
                match k.as_str(){
                    "http-user-agent"|"user-agent"=>push(&mut headers,"User-Agent",v),
                    "http-referrer"|"http-referer"|"referer"|"referrer"=>push(&mut headers,"Referer",v),
                    "inputstream.adaptive.stream_headers"=>{
                        for pair in v.split('&'){
                            if let Some((hk,hv))=pair.split_once('='){
                                push(&mut headers,hk.trim(),hv.trim());
                            }
                        }
                    }
                    _=>{}
                }
            }
        }else if !ln.is_empty()&&!ln.starts_with('#'){
            // Multicast lines (udp://, rtp://, http://.../udp/<mc>) and
            // plain http(s) live lines (HLS .m3u8 or direct TS) are both
            // backup lines; http lines are pulled and relayed by the
            // gateway when every primary line carries no data.
            let mc=parse_multicast(ln).map(|(a,port)|format!("{}:{}",a,port));
            if mc.is_some()||is_http_url(ln){
                let mc=mc.unwrap_or_default();
                let nm=if name.is_empty(){
                    if mc.is_empty(){ln.to_string()}else{mc.clone()}
                }else{name.clone()};
                // dedupe same source: keep the higher-resolution name
                let dup=out.iter_mut().find(|c|
                    (!mc.is_empty()&&c.multicast==mc)||(mc.is_empty()&&c.url==ln));
                if let Some(old)=dup{
                    if backup_rank(&nm)>backup_rank(&old.name){
                        old.name=nm; old.id=tvg_id.clone();
                        if old.headers.is_empty(){old.headers=headers.clone();}
                    }
                }else{
                    out.push(Channel{id:tvg_id.clone(),name:nm.clone(),number:9000+out.len() as i64,
                        url:ln.into(),multicast:mc,timeshift:false,group:group.clone(),
                        epg_name:epg_name(&nm),fcc:String::new(),logo:String::new(),
                        headers:headers.clone()});
                }
            }
            name=String::new(); tvg_id=String::new(); group="备用源".into(); headers=String::new();
        }
    }
    out
}
// Backup lines matching one primary channel entry, best first.
fn backup_for(cands:&[Channel],backup:&[Channel])->Vec<Channel>{
    let keys:HashSet<String>=cands.iter()
        .flat_map(|c|[backup_match_key(&c.name),backup_match_key(&c.epg_name)]).collect();
    let ids:HashSet<&str>=cands.iter().map(|c|c.id.as_str()).filter(|i|!i.is_empty()).collect();
    let mut hits:Vec<Channel>=backup.iter()
        .filter(|b|keys.contains(&backup_match_key(&b.name))
            ||keys.contains(&backup_match_key(&b.epg_name))
            ||(!b.id.is_empty()&&ids.contains(b.id.as_str())))
        .filter(|b|b.multicast.is_empty()||cands.iter().all(|c|c.multicast!=b.multicast))
        .cloned().collect();
    hits.sort_by(|a,b|backup_rank(&b.name).cmp(&backup_rank(&a.name)).then(a.name.cmp(&b.name)));
    hits
}
fn fetch_backup_url(url:&str)->Result<String,String>{
    let resp=ureq::get(url).set("User-Agent","iptv-gateway backup-source")
        .timeout(Duration::from_secs(15)).call().map_err(|e|e.to_string())?;
    let mut raw=Vec::new();
    resp.into_reader().take(5*1024*1024).read_to_end(&mut raw).map_err(|e|e.to_string())?;
    String::from_utf8(raw).map_err(|e|e.to_string())
}

// ---- operator ----
struct Operator{
    cfg:Cfg, client:HttpClient, token:Mutex<Option<String>>, channels:Mutex<Vec<Channel>>,
    signed:Mutex<HashMap<String,(String,Instant)>>, login_at:Mutex<u64>, last_error:Mutex<String>,
    login_lock:Mutex<()>, failed_at:Mutex<Option<Instant>>,
}
impl Operator{
    fn new(cfg:Cfg)->Self{ Operator{cfg,client:HttpClient::default(),token:Mutex::new(None),channels:Mutex::new(Vec::new()),
        signed:Mutex::new(HashMap::new()),login_at:Mutex::new(0),last_error:Mutex::new(String::new()),login_lock:Mutex::new(()),failed_at:Mutex::new(None)} }
    fn configured(&self)->bool{ ["USERID","PASS","STBID","MAC"].iter().all(|k|self.cfg.get(*k).map(|v|!v.is_empty()).unwrap_or(false)) }
    // 运营商 authenticator 里的 MAC 必须是冒号格式；无冒号 12 位
    // 会被判「账号已绑定其他机顶盒」(91007)。统一规范化，
    // 配置里填哪种都能登录。
    fn mac(&self)->String{ normalize_mac(&self.cfg.get("MAC").cloned().unwrap_or_default()) }
    fn iface(&self)->String{ self.cfg.get("UPSTREAM_IFACE").cloned().unwrap_or_default() }
    fn authenticator(&self,encry:&str)->String{
        let pass=self.cfg.get("PASS").cloned().unwrap_or_default();
        let mut key=format!("{}{}",pass,"0".repeat(24)); key.truncate(24);
        let stb_ip=self.cfg.get("STB_IP").filter(|v|!v.is_empty()).cloned().unwrap_or_else(||iface_ipv4(&self.iface()));
        let plain=format!("12345678${}${}${}${}${}$$CTC",encry,
            self.cfg.get("USERID").cloned().unwrap_or_default(),self.cfg.get("STBID").cloned().unwrap_or_default(),
            stb_ip,self.mac());
        // 3DES-ECB PKCS7
        let kb=key.as_bytes();
        let cipher=des::TdesEde3::new_from_slice(&kb[..24]).unwrap();
        let mut data=plain.into_bytes();
        let pad=8-(data.len()%8); data.extend(std::iter::repeat(pad as u8).take(pad));
        let mut out=String::new();
        for chunk in data.chunks(8){
            let mut block=cipher::generic_array::GenericArray::clone_from_slice(chunk);
            cipher.encrypt_block(&mut block);
            for b in block{ out.push_str(&format!("{:02X}",b)); }
        } out
    }
    fn post(&self,url:&str,body:Value,headers:&[(&str,&str)])->Result<Value,String>{
        let text=self.client.post_json(url,&body,headers,&self.iface(),10)?;
        serde_json::from_str(&text).map_err(|e|format!("{}: {}",url,e))
    }
    fn login(&self)->Result<Vec<Channel>,String>{
        if !self.configured(){ return Err("account not configured: set USERID/PASS/STBID/MAC (iptv-gateway setup or the web UI)".into()); }
        let cfg=&self.cfg; let uid=cfg.get("USERID").cloned().unwrap_or_default();
        let auth=cfg.get("AUTH_SRV").cloned().unwrap_or_default();
        let epg=cfg.get("EPG_SRV").cloned().unwrap_or_default();
        let uios=cfg.get("UIOS_SRV").cloned().unwrap_or_default();
        let r=self.post(&format!("{}/bj_stb/V1/STB/open",auth),json!({"action":"Login","userID":uid}),&[])?;
        let enc=r["encryToken"].as_str().ok_or("no encryToken")?.to_string();
        let r=self.post(&format!("{}/bj_stb/V1/STB/userAuthenticator",auth),
            json!({"action":"Login","userID":uid,"authenticator":self.authenticator(&enc)}),&[])?;
        let token=r["userToken"].as_str().ok_or_else(||format!(
            "userAuthenticator 失败 returnCode={} {}",
            r["returnCode"].as_i64().map(|c|c.to_string()).unwrap_or_else(||"?".into()),
            r["errorMsg"].as_str().unwrap_or("no userToken")))?.to_string();
        let tl=self.post(&format!("{}/EPGServices/TerminalLogin?userID={}",epg,pct_encode(&uid)),
            json!({"action":"Login","userID":uid}),&[])?;
        let enc2=tl["data"]["encryToken"].as_str().ok_or("no TerminalLogin encryToken")?.to_string();
        self.post(&format!("{}/EPGServices/EPGAuth",epg),
            json!({"action":"Login","userID":uid,"authenticator":self.authenticator(&enc2),"userToken":token}),&[])?;
        self.post(&format!("{}/EPG/jsp/index4UIOS.jsp",uios),
            json!({"STBID":cfg.get("STBID").cloned().unwrap_or_default(),"UserID":uid}),&[("Authorization",&token)])?;
        let ch=self.post(&format!("{}/bj_stb/V1/STB/channelAcquire",auth),
            json!({"action":"Login","userID":uid,"userToken":token}),&[])?;
        let channels=normalize_channels(&ch["channleInfoStruct"]);
        *self.token.lock().unwrap()=Some(token);
        *self.channels.lock().unwrap()=channels.clone();
        self.signed.lock().unwrap().clear();
        *self.login_at.lock().unwrap()=now_s();
        *self.last_error.lock().unwrap()=String::new();
        log(&format!("login ok, channels={} catchup={} multicast={}",channels.len(),
            channels.iter().filter(|c|c.timeshift).count(),channels.iter().filter(|c|!c.multicast.is_empty()).count()));
        Ok(channels)
    }
    fn ensure_login(&self,force:bool)->Result<String,String>{
        let _g=self.login_lock.lock().unwrap();
        let fresh=self.token.lock().unwrap().is_some() && now_s()-*self.login_at.lock().unwrap()<6*3600;
        if force||!fresh{
            if !force{ if let Some(t)=*self.failed_at.lock().unwrap(){ if t.elapsed()<Duration::from_secs(30){
                return Err(self.last_error.lock().unwrap().clone()); } } }
            match self.login(){ Ok(_)=>{*self.failed_at.lock().unwrap()=None;}
                Err(e)=>{*self.failed_at.lock().unwrap()=Some(Instant::now());*self.last_error.lock().unwrap()=e.clone();return Err(e);} }
        }
        Ok(self.token.lock().unwrap().clone().unwrap_or_default())
    }
    fn heartbeat(&self)->Result<(),String>{
        let token=self.ensure_login(false)?;
        self.post(&format!("{}/EPG/jsp/heartBeat4UIOS.jsp",self.cfg.get("UIOS_SRV").cloned().unwrap_or_default()),
            json!({"STBID":self.cfg.get("STBID").cloned().unwrap_or_default(),"UserID":self.cfg.get("USERID").cloned().unwrap_or_default()}),
            &[("Authorization",&token)])?; Ok(())
    }
    fn signed_url_cached(&self,channel_id:&str)->Option<String>{
        match self.signed.lock().unwrap().get(channel_id){
            Some((u,t)) if t.elapsed()<Duration::from_secs(240)=>Some(u.clone()), _=>None }
    }
    fn signed_url(&self,channel_id:&str)->Result<String,String>{ self.signed_url_inner(channel_id,true) }
    // Export/subscription generation walks every channel: a forced
    // re-login per failing channel would kick the STB repeatedly,
    // so bulk callers use the no-force variant and re-login once.
    fn signed_url_noforce(&self,channel_id:&str)->Result<String,String>{ self.signed_url_inner(channel_id,false) }
    fn signed_url_inner(&self,channel_id:&str,force_retry:bool)->Result<String,String>{
        if let Some(u)=self.signed_url_cached(channel_id){return Ok(u);}
        let mut last=String::new();
        for attempt in 0..2{
            if attempt==1&&!force_retry{break;}
            let token=self.ensure_login(attempt==1)?;
            match self.post(&format!("{}/EPG/jsp/getPlayURL4UIOS.jsp",self.cfg.get("UIOS_SRV").cloned().unwrap_or_default()),
                json!({"ContentType":"live","ContentID":channel_id}),&[("Authorization",&token)]){
                Ok(r)=>{ if let Some(u)=r["URLs"][0]["timeshifturl"].as_str(){
                    self.signed.lock().unwrap().insert(channel_id.into(),(u.into(),Instant::now()));
                    return Ok(u.into()); } last="no timeshifturl".into(); }
                Err(e)=>last=e,
            }
        } Err(last)
    }
    fn fetch_schedule(&self,cid:&str,day:&str)->Result<Vec<Value>,String>{
        let url=format!("{}/schedules/{}_{}.json",self.cfg.get("EPG_SRV").cloned().unwrap_or_default(),cid,day);
        let text=HttpClient::default().get_text(&url,&self.iface(),8)?;
        let v:Value=serde_json::from_str(&text).map_err(|e|e.to_string())?;
        Ok(v["schedules"].as_array().cloned().unwrap_or_default())
    }
}

// ---- multicast ----
fn strip_rtp(p:&[u8])->&[u8]{
    if p.is_empty(){return &[];}
    if p[0]==0x47{return p;}
    if p.len()<12||(p[0]>>6)!=2{return &[];}
    let cc=(p[0]&0x0F) as usize; let ext=p[0]&0x10!=0; let pad=p[0]&0x20!=0;
    let mut header=12+4*cc;
    if ext{ if p.len()<header+4{return &[];} let el=u16::from_be_bytes([p[header+2],p[header+3]]) as usize; header+=4+4*el; }
    let mut end=p.len();
    if pad&&end>header{ end-=p[end-1] as usize; }
    if header>=end{return &[];}
    let payload=&p[header..end];
    if payload.first()==Some(&0x47){payload}else{&[]}
}
fn mcast_mreq(addr:&str,iface:&str)->libc::ip_mreq{
    let mut mreq:libc::ip_mreq=unsafe{std::mem::zeroed()};
    mreq.imr_multiaddr.s_addr=u32::from(addr.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::new(0,0,0,0))).to_be();
    mreq.imr_interface.s_addr=u32::from(iface_ipv4(iface).parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::new(0,0,0,0))).to_be();
    mreq
}
fn join_multicast(addr:&str,port:u16,iface:&str,rcvbuf:i64)->std::io::Result<UdpSocket>{
    // SO_REUSEADDR/REUSEPORT must be set before bind: many channels share
    // the same UDP port (e.g. 8001) with different groups, and the previous
    // channel's group lingers a few seconds after switching away -- without
    // reuse the next same-port channel fails to bind and 502s instantly.
    let sock=unsafe{
        let fd=libc::socket(libc::AF_INET,libc::SOCK_DGRAM,0);
        if fd<0{ return Err(std::io::Error::last_os_error()); }
        let one:libc::c_int=1;
        libc::setsockopt(fd,libc::SOL_SOCKET,libc::SO_REUSEADDR,&one as *const _ as *const libc::c_void,4);
        libc::setsockopt(fd,libc::SOL_SOCKET,libc::SO_REUSEPORT,&one as *const _ as *const libc::c_void,4);
        let mut sin:libc::sockaddr_in=std::mem::zeroed();
        sin.sin_family=libc::AF_INET as libc::sa_family_t;
        sin.sin_port=port.to_be();
        sin.sin_addr.s_addr=0; // INADDR_ANY
        if libc::bind(fd,&sin as *const _ as *const libc::sockaddr,std::mem::size_of::<libc::sockaddr_in>() as u32)<0{
            let e=std::io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        UdpSocket::from_raw_fd(fd)
    };
    unsafe{
        let fd=sock.as_raw_fd();
        let buf:libc::c_int=rcvbuf.clamp(65536,64*1024*1024) as libc::c_int;
        libc::setsockopt(fd,libc::SOL_SOCKET,libc::SO_RCVBUF,&buf as *const _ as *const libc::c_void,4);
        bind_device_fd(fd,iface);
        let mreq=mcast_mreq(addr,iface);
        libc::setsockopt(fd,libc::IPPROTO_IP,libc::IP_ADD_MEMBERSHIP,&mreq as *const _ as *const libc::c_void,std::mem::size_of::<libc::ip_mreq>() as u32);
    }
    Ok(sock)
}
// msd_lite-style shared ring: one ring buffer per multicast group, every
// client holds only a cursor (absolute byte position). No per-client queue
// and no per-packet clone; a slow client can never block the receiver or
// other clients -- when the ring wraps past its cursor it jumps to near
// the live edge. New clients start at a precache position behind the live
// edge so the player gets a burst immediately.
// Ring storage: file-backed mmap on tmpfs (/tmp) so clients can sendfile
// straight from the ring fd (msd_lite mechanism). The temp file is
// unlinked right after creation; pages live in RAM (OpenWrt /tmp is tmpfs,
// ~half of RAM -- a 1MB ring per active group is negligible, and idle
// groups are released after 5s). Falls back to a heap Vec if /tmp or mmap
// is unavailable; zerocopy then degrades to copy reads.
enum RingBuf{
    Mem(Vec<u8>),
    File{ fd:i32, ptr:*mut u8, cap:usize },
}
unsafe impl Send for RingBuf{}
impl RingBuf{
    fn new(cap:usize)->RingBuf{
        let cap=(cap+4095)&!4095;
        let mut tmpl=b"/tmp/iptv-ring-XXXXXX\0".to_vec();
        let fd=unsafe{ libc::mkstemp(tmpl.as_mut_ptr() as *mut libc::c_char) };
        if fd>=0{
            unsafe{ libc::unlink(tmpl.as_ptr() as *const libc::c_char); }
            if unsafe{ libc::ftruncate(fd,cap as libc::off_t) }==0{
                let ptr=unsafe{ libc::mmap(std::ptr::null_mut(),cap,libc::PROT_READ|libc::PROT_WRITE,libc::MAP_SHARED,fd,0) };
                if ptr!=libc::MAP_FAILED{
                    return RingBuf::File{fd,ptr:ptr as *mut u8,cap};
                }
            }
            unsafe{ libc::close(fd); }
        }
        log_warn("ring file/mmap unavailable, using memory ring (sendfile off)");
        RingBuf::Mem(vec![0u8;cap])
    }
    fn cap(&self)->usize{ match self{ RingBuf::Mem(v)=>v.len(), RingBuf::File{cap,..}=>*cap } }
    fn fd(&self)->Option<i32>{ match self{ RingBuf::File{fd,..}=>Some(*fd), RingBuf::Mem(_)=>None } }
    fn as_slice(&self)->&[u8]{
        match self{
            RingBuf::Mem(v)=>v,
            RingBuf::File{ptr,cap,..}=>unsafe{ std::slice::from_raw_parts(*ptr,*cap) },
        }
    }
    fn as_mut_slice(&mut self)->&mut [u8]{
        match self{
            RingBuf::Mem(v)=>v,
            RingBuf::File{ptr,cap,..}=>unsafe{ std::slice::from_raw_parts_mut(*ptr,*cap) },
        }
    }
}
impl Drop for RingBuf{
    fn drop(&mut self){
        if let RingBuf::File{fd,ptr,cap}=self{
            unsafe{ libc::munmap(*ptr as *mut libc::c_void,*cap); libc::close(*fd); }
        }
    }
}
struct Ring{ buf:RingBuf, head:u64, last_data:Option<Instant> }
impl Ring{
    fn new(cap:usize)->Ring{ Ring{buf:RingBuf::new(cap),head:0,last_data:None} }
    fn cap(&self)->u64{ self.buf.cap() as u64 }
    fn write(&mut self,data:&[u8]){
        let cap=self.cap();
        let buf=self.buf.as_mut_slice();
        let mut off=0usize;
        while off<data.len(){
            let pos=((self.head+off as u64)%cap) as usize;
            let n=(data.len()-off).min(buf.len()-pos);
            buf[pos..pos+n].copy_from_slice(&data[off..off+n]);
            off+=n;
        }
        self.head+=data.len() as u64;
        self.last_data=Some(Instant::now());
    }
    // copy up to max bytes starting at absolute pos; caller ensures pos<head
    // and head-pos<=cap
    fn read(&self,pos:u64,max:usize,out:&mut Vec<u8>)->u64{
        let cap=self.cap();
        let buf=self.buf.as_slice();
        let avail=(self.head-pos).min(max as u64);
        let mut done=0u64;
        while done<avail{
            let p=((pos+done)%cap) as usize;
            let n=((avail-done) as usize).min(buf.len()-p);
            out.extend_from_slice(&buf[p..p+n]);
            done+=n as u64;
        }
        done
    }
    // sendfile segments (offset,count) for up to max bytes at pos: one
    // segment, or two when the range wraps the ring end
    fn segments(&self,pos:u64,max:usize)->Vec<(i64,usize)>{
        let cap=self.cap();
        let avail=(self.head-pos).min(max as u64) as usize;
        let p=(pos%cap) as usize;
        let first=avail.min(self.buf.cap()-p);
        if first>=avail{ vec![(p as i64,avail)] }
        else{ vec![(p as i64,first),(0,avail-first)] }
    }
}
struct Group{
    addr:String,port:u16,ring:Mutex<Ring>,notify:Condvar,clients:AtomicUsize,
    // cursor id -> absolute position, for real ring lag (pool usage):
    // received-but-not-yet-sent bytes for the slowest viewer
    positions:Mutex<HashMap<u64,u64>>,
    packets:AtomicU64,bytes:AtomicU64,dropped:AtomicU64,started:Instant,last_client:Mutex<Instant>,stop:AtomicBool,alive:AtomicBool,ever_client:AtomicBool,sample:Mutex<(Instant,u64)>,
}
impl Group{
    fn idle(&self)->bool{
        // rtp2httpd policy: no viewers -> leave the multicast group
        // immediately, no idle retention (frees the operator group
        // allowance at once). ever_client guards the brief window
        // between group creation and the first cursor registering.
        // The ring itself is kept for switch-back reuse (LRU 3).
        self.ever_client.load(Ordering::SeqCst)&&self.clients.load(Ordering::SeqCst)==0
    }
}
enum Batch{ Copy(Vec<u8>), File{ fd:i32, segs:Vec<(i64,usize)> } }
static NEXT_CURSOR_ID: AtomicU64 = AtomicU64::new(1);
struct Cursor{ group:Arc<Group>, pos:u64, stat:Option<Arc<ClientStat>>, id:u64 }
impl Cursor{
    fn new(group:Arc<Group>,pos:u64)->Cursor{
        let id=NEXT_CURSOR_ID.fetch_add(1,Ordering::SeqCst);
        group.positions.lock().unwrap().insert(id,pos);
        Cursor{group,pos,stat:None,id}
    }
    fn sync_pos(&self){ self.group.positions.lock().unwrap().insert(self.id,self.pos); }
}
impl Drop for Cursor{
    fn drop(&mut self){
        self.group.positions.lock().unwrap().remove(&self.id);
        self.group.clients.fetch_sub(1,Ordering::SeqCst);
        *self.group.last_client.lock().unwrap()=Instant::now();
        self.group.notify.notify_all();
    }
}
impl Cursor{
    // Wait until data is available at the cursor (precache counts) or the
    // timeout passes. Returns false on timeout / dead group with no data.
    fn wait_first(&mut self,timeout:Duration)->bool{
        let deadline=Instant::now()+timeout;
        let mut ring=self.group.ring.lock().unwrap();
        loop{
            if ring.head>self.pos{ return true; }
            if !self.group.alive.load(Ordering::SeqCst){ return false; }
            let remain=deadline.saturating_duration_since(Instant::now());
            if remain.is_zero(){ return false; }
            let (r,_)=self.group.notify.wait_timeout(ring,remain.min(Duration::from_millis(500))).unwrap();
            ring=r;
        }
    }
    fn read_batch(&mut self,stall:Duration)->Result<Option<Vec<u8>>,()>{
        match self.next_batch(stall,false)?{
            Some(Batch::Copy(v))=>Ok(Some(v)),
            _=>Ok(None),
        }
    }
    // One coalesced batch (up to 64KB, waiting up to 70ms to fill).
    // zerocopy + file ring -> sendfile segments (lock released before the
    // actual send, cursor already advanced; a client that then fails is
    // disconnected anyway). Otherwise a copied Vec.
    // Ok(Some) data, Ok(None) source stalled for `stall`, Err(()) group closed.
    fn next_batch(&mut self,stall:Duration,zerocopy:bool)->Result<Option<Batch>,()>{
        let deadline=Instant::now()+stall;
        let mut ring=self.group.ring.lock().unwrap();
        // wait for first bytes
        loop{
            if ring.head>self.pos{ break; }
            if !self.group.alive.load(Ordering::SeqCst){ return Err(()); }
            let remain=deadline.saturating_duration_since(Instant::now());
            if remain.is_zero(){ return Ok(None); }
            let (r,_)=self.group.notify.wait_timeout(ring,remain.min(Duration::from_millis(500))).unwrap();
            ring=r;
        }
        // coalesce: give the receiver up to 70ms to fill 64KB (precache
        // bursts already exceed it and return immediately)
        let fill_deadline=Instant::now()+Duration::from_millis(70);
        while ring.head-self.pos<65536{
            let remain=fill_deadline.saturating_duration_since(Instant::now());
            if remain.is_zero(){ break; }
            let (r,t)=self.group.notify.wait_timeout(ring,remain).unwrap();
            ring=r;
            if t.timed_out(){ break; }
        }
        // slow client: ring wrapped past cursor -> jump near live edge
        let cap=ring.cap();
        if let Some(stat)=&self.stat{
            let q=ring.head.saturating_sub(self.pos);
            stat.queue.store(q,Ordering::Relaxed);
            stat.queue_cap.store(cap as u64,Ordering::Relaxed);
            stat.queue_peak.fetch_max(q.min(cap as u64),Ordering::Relaxed);
        }
        if ring.head-self.pos>cap{
            let keep=(cap/4).min(262144);
            let skipped=(ring.head-keep)-self.pos;
            self.group.dropped.fetch_add(skipped,Ordering::Relaxed);
            if let Some(stat)=&self.stat{ stat.dropped.fetch_add(skipped,Ordering::Relaxed); }
            log_debug(&format!("slow client skip {} bytes to live edge {}:{}",skipped,self.group.addr,self.group.port));
            self.pos=ring.head-keep;
        }
        if zerocopy{
            if let Some(fd)=ring.buf.fd(){
                let segs=ring.segments(self.pos,65536);
                let n:usize=segs.iter().map(|s|s.1).sum();
                self.pos+=n as u64;
                self.sync_pos();
                return Ok(Some(Batch::File{fd,segs}));
            }
        }
        let mut out=Vec::with_capacity(65536);
        let n=ring.read(self.pos,65536,&mut out);
        self.pos+=n;
        drop(ring);
        self.sync_pos();
        Ok(Some(Batch::Copy(out)))
    }
}
struct Hub{ iface:String, fcc_iface:String, rcvbuf:i64, pool_max:i64, rejoin_s:i64, groups:Mutex<HashMap<(String,u16),Arc<Group>>> }
impl Hub{
    fn new(iface:String,cfg:&Cfg)->Self{ Hub{iface,fcc_iface:cfg_iface(cfg,"FCC_IFACE"),rcvbuf:cfg_int(cfg,"UDP_RCVBUF_SIZE",4194304),pool_max:cfg_int(cfg,"BUFFER_POOL_MAX_SIZE",8388608),rejoin_s:cfg_int(cfg,"MCAST_REJOIN_INTERVAL",0),groups:Mutex::new(HashMap::new())} }
    fn ring_cap(&self)->usize{
        // BUFFER_POOL_MAX_SIZE is the shared ring size per group.
        // Floor 8MB: sendfile zerocopy references ring pages in the TCP
        // send/retransmit queue, so the ring must not wrap back over
        // in-flight pages. At Beijing HD 16-19Mbps a 1MB ring wraps in
        // ~0.45s -- inside Wi-Fi retransmit time -- corrupting TS in
        // flight (stutter only with zerocopy on; copy mode is immune).
        // 8MB wraps in ~3.5s at 19Mbps, ~7.6s at 8.8Mbps.
        if self.pool_max>0{ (self.pool_max as usize).clamp(8*1024*1024,16*1024*1024) } else { 8*1024*1024 }
    }
    // Ring LRU: a group with no viewers leaves immediately
    // (rtp2httpd policy); only the
    // 3 most recently used stopped groups keep their 8MB ring for
    // switch-back reuse, older ones are dropped from the map so the
    // ring (tmpfs mmap) is freed instead of leaking per watched channel.
    fn prune_idle(&self){
        let mut groups=self.groups.lock().unwrap();
        for g in groups.values()
            .filter(|g|g.alive.load(Ordering::SeqCst)&&g.idle()){
            g.stop.store(true,Ordering::SeqCst);
        }
        let mut stopped:Vec<((String,u16),Instant)>=groups.iter()
            .filter(|(_,g)|!g.alive.load(Ordering::SeqCst)&&g.clients.load(Ordering::SeqCst)==0)
            .map(|(k,g)|(k.clone(),*g.last_client.lock().unwrap())).collect();
        if stopped.len()>3{
            stopped.sort_by_key(|x|x.1);
            for (k,_) in &stopped[..stopped.len()-3]{
                if let Some(g)=groups.remove(k){
                    log_debug(&format!("ring LRU evict {}:{} (free {}KB ring)",g.addr,g.port,g.ring.lock().unwrap().cap()/1024));
                }
            }
        }
    }
    fn subscribe(&self,addr:&str,port:u16)->std::io::Result<Cursor>{
        let key=(addr.to_string(),port);
        self.prune_idle();
        let mut groups=self.groups.lock().unwrap();
        let need=match groups.get(&key){ None=>true, Some(g)=>g.stop.load(Ordering::SeqCst)||!g.alive.load(Ordering::SeqCst) };
        if need{
            let sock=join_multicast(addr,port,&self.iface,self.rcvbuf)?;
            // Revive a retained stopped group reusing its ring instead
            // of allocating a fresh 8MB one.
            let g=match groups.get(&key){
                // Only revive once the old receiver has fully exited;
                // a still-exiting receiver keeps its stop flag and
                // dies on its own, replaced by a fresh group.
                Some(old) if !old.alive.load(Ordering::SeqCst)=>{
                    old.ever_client.store(false,Ordering::SeqCst);
                    old.stop.store(false,Ordering::SeqCst);
                    old.alive.store(true,Ordering::SeqCst);
                    old.clone()
                }
                _=>{
                    let g=Arc::new(Group{addr:addr.into(),port,
                        ring:Mutex::new(Ring::new(self.ring_cap())),
                        notify:Condvar::new(),clients:AtomicUsize::new(0),positions:Mutex::new(HashMap::new()),
                        packets:AtomicU64::new(0),bytes:AtomicU64::new(0),dropped:AtomicU64::new(0),
                        started:Instant::now(),last_client:Mutex::new(Instant::now()),
                        stop:AtomicBool::new(false),alive:AtomicBool::new(true),ever_client:AtomicBool::new(false),sample:Mutex::new((Instant::now(),0))});
                    groups.insert(key.clone(),g.clone());
                    g
                }
            };
            log(&format!("multicast join {}:{} via {} (fcc via {}, ring {}KB)",addr,port,if self.iface.is_empty(){"default"}else{&self.iface},self.fcc_iface,self.ring_cap()/1024));
            let gg=g.clone();
            let (rejoin_s,rejoin_iface)=(self.rejoin_s,self.iface.clone());
            std::thread::spawn(move||{
                let _=sock.set_read_timeout(Some(Duration::from_secs(1)));
                let mut buf=[0u8;65536];
                let mut last_rejoin=Instant::now();
                loop{
                    if gg.stop.load(Ordering::SeqCst){break;}
                    // unconditional timed rejoin (msd_lite style): checked
                    // every loop pass, not only when the socket times out,
                    // so it also fires while data is flowing
                    if rejoin_s>0&&last_rejoin.elapsed()>=Duration::from_secs(rejoin_s as u64){
                        last_rejoin=Instant::now();
                        unsafe{
                            let fd=sock.as_raw_fd();
                            let mreq=mcast_mreq(&gg.addr,&rejoin_iface);
                            libc::setsockopt(fd,libc::IPPROTO_IP,libc::IP_DROP_MEMBERSHIP,&mreq as *const _ as *const libc::c_void,std::mem::size_of::<libc::ip_mreq>() as u32);
                            libc::setsockopt(fd,libc::IPPROTO_IP,libc::IP_ADD_MEMBERSHIP,&mreq as *const _ as *const libc::c_void,std::mem::size_of::<libc::ip_mreq>() as u32);
                        }
                        log_debug(&format!("multicast rejoin {}:{}",gg.addr,gg.port));
                    }
                    match sock.recv(&mut buf){
                        Ok(n)=>{
                            let payload=strip_rtp(&buf[..n]);
                            if payload.is_empty(){continue;}
                            gg.packets.fetch_add(1,Ordering::Relaxed);
                            gg.bytes.fetch_add(payload.len() as u64,Ordering::Relaxed);
                            {
                                let mut ring=gg.ring.lock().unwrap();
                                ring.write(payload);
                            }
                            gg.notify.notify_all();
                            // idle check must also run while data flows, otherwise
                            // groups with no clients never leave and exhaust the
                            // operator's simultaneous multicast group limit
                            if gg.idle(){break;}
                        }
                        Err(e) if e.kind()==std::io::ErrorKind::WouldBlock||e.kind()==std::io::ErrorKind::TimedOut=>{
                            if gg.idle(){break;}
                        }
                        Err(_)=>break,
                    }
                }
                gg.alive.store(false,Ordering::SeqCst);
                gg.notify.notify_all();
                log(&format!("multicast leave {}:{} packets={} bytes={} dropped={}",gg.addr,gg.port,gg.packets.load(Ordering::Relaxed),gg.bytes.load(Ordering::Relaxed),gg.dropped.load(Ordering::Relaxed)));
            });
        }
        let g=groups.get(&key).unwrap().clone();
        g.clients.fetch_add(1,Ordering::SeqCst);
        g.ever_client.store(true,Ordering::SeqCst);
        *g.last_client.lock().unwrap()=Instant::now();
        // precache: start behind the live edge (up to half the ring) when
        // data is fresh; if the source has gone quiet, start at the edge
        // so failover still detects a dead line instead of replaying stale
        // precache
        let pos={
            let ring=g.ring.lock().unwrap();
            let fresh=ring.last_data.map(|t|t.elapsed()<Duration::from_secs(2)).unwrap_or(false);
            if fresh{
                let cap=ring.cap();
                // up to 2MB precache burst: fills the player buffer at
                // once on switch-back instead of realtime-rate waiting;
                // cursor lag stays <=1/4 ring so wrap headroom is large
                ring.head.saturating_sub((cap/4).min(2*1024*1024).min(ring.head))
            }else{ ring.head }
        };
        Ok(Cursor::new(g,pos))
    }
    fn stop_idle(&self){
        // Free operator group allowance before a probe run: warm idle
        // groups + probe joins together exhaust it and false-negative.
        for g in self.groups.lock().unwrap().values(){
            if g.clients.load(Ordering::SeqCst)==0{ g.stop.store(true,Ordering::SeqCst); }
        }
    }
    // Per-group receiver rows + aggregate ring usage for the status card.
    fn relay_groups(&self,names:&std::collections::HashMap<String,String>,order:&[String])->(Vec<Value>,u64,u64,f64,u64){
        // Worker rows aligned with connection rows: same order as the
        // clients' service addresses (HashMap order is random), and
        // labelled with channel name + udp address like the service
        // column, so the two sections visibly match.
        let mut groups:Vec<Arc<Group>>=self.groups.lock().unwrap().values()
            .filter(|g|g.alive.load(Ordering::SeqCst)&&g.clients.load(Ordering::SeqCst)>0).cloned().collect();
        groups.sort_by_key(|g|order.iter().position(|a|a==&format!("{}:{}",g.addr,g.port)).unwrap_or(usize::MAX));
        let (mut used_kb,mut total_kb,mut bw,mut recv_bytes)=(0u64,0u64,0f64,0u64);
        let mut rows=Vec::new();
        for (i,g) in groups.iter().enumerate(){
            // Pool usage is the real lag: bytes received but not yet
            // sent to the slowest viewer (head - min cursor), capped
            // at ring size. head.min(cap) pinned at 100% once the
            // ring had wrapped once -- the ring is circular, not full.
            let (head,cap)={ let ring=g.ring.lock().unwrap(); (ring.head,ring.cap()) };
            let slowest=g.positions.lock().unwrap().values().min().copied();
            let used=slowest.map(|pos|head.saturating_sub(pos).min(cap)).unwrap_or(0);
            used_kb+=used/1024; total_kb+=cap/1024;
            let bytes=g.bytes.load(Ordering::Relaxed); recv_bytes+=bytes;
            let rate={
                let now=Instant::now();
                let mut sample=g.sample.lock().unwrap();
                let dt=now.duration_since(sample.0).as_secs_f64();
                let r=if dt>=0.2{ bytes.saturating_sub(sample.1) as f64/dt }else{ 0.0 };
                if dt>=0.2{ *sample=(now,bytes); }
                r
            };
            bw+=rate;
            let mc=format!("{}:{}",g.addr,g.port);
            let ch=names.get(&mc).cloned().unwrap_or_default();
            let svc=service_label(&ch,&mc);
            rows.push(json!({
                "label":format!("#{} 组播接收 {}（PID {}）",i,svc.replace('\n'," "),std::process::id()),"name":format!("Worker #{}",i),"sub":format!("组播接收 {} · PID {}",svc.replace('\n'," "),std::process::id()),"serviceUrl":svc,"droppedBytes":g.dropped.load(Ordering::Relaxed),
                "activeClients":g.clients.load(Ordering::SeqCst),
                "currentBandwidth":rate,"totalBytes":bytes,
                "poolUsedKb":used/1024,"poolTotalKb":cap/1024,
                "sendTotal":g.packets.load(Ordering::Relaxed),
                "sendEagain":0,"sendBatch":Value::Null,
            }));
        }
        (rows,used_kb,total_kb,bw,recv_bytes)
    }
    fn stats(&self)->Vec<Value>{
        self.groups.lock().unwrap().values().filter(|g|g.alive.load(Ordering::SeqCst)).map(|g|json!({
            "addr":format!("{}:{}",g.addr,g.port),"clients":g.clients.load(Ordering::SeqCst),
            "packets":g.packets.load(Ordering::Relaxed),"bytes":g.bytes.load(Ordering::Relaxed),
            "dropped":g.dropped.load(Ordering::Relaxed),
            "uptime_s":g.started.elapsed().as_secs()})).collect()
    }
}
fn probe_multicast(addr:&str,port:u16,iface:&str,seconds:f64,early_ok:u64)->Value{ probe_multicast_rcv(addr,port,iface,seconds,early_ok,4194304) }
fn probe_multicast_rcv(addr:&str,port:u16,iface:&str,seconds:f64,early_ok:u64,rcvbuf:i64)->Value{
    let seconds=seconds.clamp(0.5,10.0);
    let sock=match join_multicast(addr,port,iface,rcvbuf){ Ok(s)=>s, Err(e)=>return json!({"addr":format!("{}:{}",addr,port),"ok":false,"error":e.to_string()}) };
    let _=sock.set_read_timeout(Some(Duration::from_millis(500)));
    let (mut packets,mut ts_packets,mut ts_bytes)=(0u64,0u64,0u64);
    let mut first:Option<Instant>=None;
    let deadline=Instant::now()+Duration::from_secs_f64(seconds);
    let mut buf=[0u8;65536];
    while Instant::now()<deadline{
        match sock.recv(&mut buf){
            Ok(n)=>{ if first.is_none(){first=Some(Instant::now());} packets+=1;
                let p=strip_rtp(&buf[..n]);
                if !p.is_empty(){ ts_packets+=1; ts_bytes+=p.len() as u64;
                    if early_ok>0&&ts_packets>=early_ok{break;} } }
            Err(_)=>continue,
        }
    }
    let span=first.map(|t|t.elapsed().as_secs_f64().max(0.1)).unwrap_or(seconds);
    json!({"addr":format!("{}:{}",addr,port),"ok":ts_packets>0,"packets":packets,"ts_packets":ts_packets,
        "bytes":ts_bytes,"bitrate_mbps":if ts_bytes>0{(ts_bytes as f64*8.0/span/1e6*100.0).round()/100.0}else{0.0},
        "seconds":(seconds*10.0).round()/10.0})
}

// ---- RTSP relay ----
struct Rtsp{ sock:TcpStream, buf:Vec<u8>, pos:usize, cseq:u32, session:String, url:String, opened:bool }
fn url_join(base:&str,rel:&str)->String{
    if rel.starts_with("rtsp://")||rel.starts_with("http"){return rel.into();}
    if let Some(i)=base.rfind('/'){ return format!("{}{}",&base[..i+1],rel); }
    rel.into()
}
fn parse_sdp(sdp:&str,base:&str)->(String,String){
    let (mut session,mut media)=(String::new(),Vec::<(String,String)>::new());
    let mut cur:Option<usize>=None;
    for line in sdp.replace("\r\n","\n").lines(){
        if let Some(m)=line.strip_prefix("m="){ media.push((m.split(' ').next().unwrap_or("").into(),String::new())); cur=Some(media.len()-1); }
        else if let Some(v)=line.strip_prefix("a=control:"){
            match cur{ None=>session=v.trim().into(), Some(i)=>media[i].1=v.trim().into() }
        }
    }
    let chosen=media.iter().find(|(k,c)|k=="video"&&!c.is_empty()).or_else(||media.iter().find(|(_,c)|!c.is_empty()))
        .map(|(_,c)|c.clone()).unwrap_or_default();
    let aggregate=if !session.is_empty()&&session!="*"{url_join(base,&session)}else{base.into()};
    let track=if !chosen.is_empty()&&chosen!="*"{
        let b=if aggregate.ends_with('/'){aggregate.clone()}else{format!("{}/",aggregate)};
        url_join(&b,&chosen)
    }else{aggregate.clone()};
    (aggregate,track)
}
impl Rtsp{
    fn connect(url:&str,iface:&str)->Result<Self,String>{
        let rest=url.strip_prefix("rtsp://").ok_or("bad rtsp url")?;
        let authority=rest.split('/').next().unwrap_or("");
        let (host,port)=match authority.rsplit_once(':'){Some((h,p))=>(h.to_string(),p.parse().unwrap_or(554)),None=>(authority.into(),554)};
        let sock=connect_bound_force(&host,port,Duration::from_secs(15),iface,true).map_err(|e|e.to_string())?;
        Ok(Rtsp{sock,buf:Vec::with_capacity(131072),pos:0,cseq:0,session:String::new(),url:url.into(),opened:false})
    }
    fn send(&mut self,method:&str,url:&str,extra:&[(&str,&str)])->Result<(),String>{
        self.cseq+=1;
        let mut s=format!("{} {} RTSP/1.0\r\nCSeq: {}\r\nUser-Agent: iptv-gateway/{}\r\n",method,url,self.cseq,VERSION);
        if !self.session.is_empty(){ s.push_str(&format!("Session: {}\r\n",self.session)); }
        for (k,v) in extra{ s.push_str(&format!("{}: {}\r\n",k,v)); }
        s.push_str("\r\n");
        self.sock.write_all(s.as_bytes()).map_err(|e|e.to_string())
    }
    // Offset cursor over a reused buffer: no Vec::drain/insert(0)
    // memmoves per packet; compact only when the consumed prefix is
    // large and the tail is small.
    fn avail(&self)->usize{ self.buf.len()-self.pos }
    fn compact(&mut self){
        if self.pos==self.buf.len(){ self.buf.clear(); self.pos=0; }
        else if self.pos>=65536{ self.buf.drain(..self.pos); self.pos=0; }
    }
    fn fill_some(&mut self)->Result<usize,String>{
        self.compact();
        let mut chunk=[0u8;65536];
        let r=self.sock.read(&mut chunk).map_err(|e|e.to_string())?;
        if r==0{return Err("RTSP connection closed".into());}
        self.buf.extend_from_slice(&chunk[..r]);
        Ok(r)
    }
    fn read_exact(&mut self,n:usize)->Result<Vec<u8>,String>{
        let _=self.sock.set_read_timeout(Some(Duration::from_secs(30)));
        while self.avail()<n{ self.fill_some()?; }
        let out=self.buf[self.pos..self.pos+n].to_vec();
        self.pos+=n; self.compact();
        Ok(out)
    }
    fn read_response(&mut self)->Result<(u32,HashMap<String,String>,Vec<u8>),String>{
        loop{
            loop{
                if self.buf[self.pos..].windows(4).any(|w|w==b"\r\n\r\n"){break;}
                if self.buf.get(self.pos)==Some(&b'$')&&self.avail()>=4{
                    let len=u16::from_be_bytes([self.buf[self.pos+2],self.buf[self.pos+3]]) as usize;
                    self.read_exact(4+len)?; continue;
                }
                self.fill_some()?;
            }
            let rel=self.buf[self.pos..].windows(4).position(|w|w==b"\r\n\r\n").unwrap();
            let head:Vec<u8>=self.buf[self.pos..self.pos+rel+4].to_vec();
            self.pos+=rel+4; self.compact();
            let text=String::from_utf8_lossy(&head).into_owned();
            let mut lines=text.lines();
            let first=lines.next().unwrap_or("");
            if !first.starts_with("RTSP/"){continue;}
            let status:u32=first.split(' ').nth(1).and_then(|s|s.parse().ok()).unwrap_or(0);
            let mut headers:HashMap<String,String>=HashMap::new();
            for line in lines{ if let Some((k,v))=line.split_once(':'){ headers.insert(k.trim().to_lowercase(),v.trim().into()); } }
            let len:usize=headers.get("content-length").and_then(|v|v.parse::<usize>().ok()).unwrap_or(0);
            let body=if len>0{self.read_exact(len)?}else{Vec::new()};
            return Ok((status,headers,body));
        }
    }
    fn open(url:&str,iface:&str)->Result<Self,String>{
        let mut url=url.to_string();
        let mut rtsp;
        let (status,headers,body);
        let mut tries=0;
        loop{
            rtsp=Rtsp::connect(&url,iface)?;
            rtsp.send("DESCRIBE",&url,&[("Accept","application/sdp")])?;
            let r=rtsp.read_response()?;
            tries+=1;
            if [301,302,303,307,308].contains(&r.0)&&r.1.contains_key("location")&&tries<4{
                url=url_join(&url,&r.1["location"]); continue;
            }
            status=r.0; headers=r.1; body=r.2; break;
        }
        if status!=200{return Err(format!("DESCRIBE -> {}",status));}
        let base=headers.get("content-base").cloned().unwrap_or_else(||url.clone());
        let (aggregate,track)=parse_sdp(&String::from_utf8_lossy(&body),&base);
        rtsp.send("SETUP",&track,&[("Transport","RTP/AVP/TCP;unicast;interleaved=0-1")])?;
        let (status,headers,_)=rtsp.read_response()?;
        if status!=200{return Err(format!("SETUP -> {}",status));}
        rtsp.session=headers.get("session").cloned().unwrap_or_default().split(';').next().unwrap_or("").trim().into();
        rtsp.send("PLAY",&aggregate,&[("Range","npt=0.000-")])?;
        let (status,_,_)=rtsp.read_response()?;
        if status!=200{return Err(format!("PLAY -> {}",status));}
        let _=rtsp.sock.set_read_timeout(Some(Duration::from_secs(30)));
        rtsp.opened=true; rtsp.url=url.clone();
        log(&format!("rtsp relay open {}",parse_url(&url.replace("rtsp://","http://")).map(|u|u.host).unwrap_or_default()));
        Ok(rtsp)
    }
    // Coalesce catchup TS into one 64KB batch (or 30ms after the
    // first packet) in a caller-reused buffer, instead of one
    // ~1316-byte write per RTP packet. Partial frames stay in the
    // offset buffer and resume on the next call.
    fn next_batch(&mut self,out:&mut Vec<u8>)->bool{
        out.clear();
        let mut deadline:Option<Instant>=None;
        loop{
            if out.len()>=65536{return true;}
            if let Some(d)=deadline{
                if Instant::now()>=d{return true;}
            }
            // parse one complete interleaved frame if buffered
            if self.avail()>=1&&self.buf[self.pos]!=b'$'{
                let (status,_,_)=match self.read_response(){Ok(r)=>r,Err(_)=>return !out.is_empty()};
                if status>=400{return !out.is_empty();}
                continue;
            }
            if self.avail()>=4{
                let chan=self.buf[self.pos+1];
                let len=u16::from_be_bytes([self.buf[self.pos+2],self.buf[self.pos+3]]) as usize;
                if self.avail()>=4+len{
                    let ts_start=self.pos+4;
                    let ts=strip_rtp(&self.buf[ts_start..ts_start+len]);
                    let (off,n)=(ts.as_ptr() as usize-self.buf.as_ptr() as usize,ts.len());
                    if chan==0&&n>0{
                        if deadline.is_none(){ deadline=Some(Instant::now()+Duration::from_millis(30)); }
                        out.extend_from_slice(&self.buf[off..off+n]);
                    }
                    self.pos+=4+len; self.compact();
                    continue;
                }
            }
            // need more bytes: block for the first packet, then only
            // until the 30ms coalesce deadline
            let timeout=match deadline{
                None=>Duration::from_secs(30),
                Some(d)=>d.saturating_duration_since(Instant::now()).max(Duration::from_millis(1)),
            };
            let _=self.sock.set_read_timeout(Some(timeout));
            match self.fill_some(){
                Ok(_)=>{},
                Err(e)=>{
                    if !out.is_empty()&&(e.contains("timed out")||e.contains("WouldBlock")||e.contains("temporarily")){
                        return true;
                    }
                    return !out.is_empty();
                }
            }
        }
    }
    fn close(&mut self){
        if self.opened{ let u=self.url.clone(); let _=self.send("TEARDOWN",&u,&[]); }
        let _=self.sock.shutdown(std::net::Shutdown::Both);
    }
}

// ---- operator adapter trait (multi-operator ready) ----
// Beijing Unicom is the first implemented adapter. Future adapters
// (Beijing Mobile / Telecom / other regions) implement this trait;
// OPERATOR config selects the adapter, unknown values error out
// explicitly instead of pretending to be supported.
trait OperatorAdapter: Send + Sync {
    fn name(&self) -> &'static str;
    fn configured(&self) -> bool;
    fn ensure_login(&self, force: bool) -> Result<String, String>;
    fn heartbeat(&self) -> Result<(), String>;
    fn signed_url(&self, channel_id: &str) -> Result<String, String>;
    fn signed_url_cached(&self, _channel_id: &str) -> Option<String> { None }
    fn signed_url_noforce(&self, channel_id: &str) -> Result<String, String> { self.signed_url(channel_id) }
    fn fetch_schedule(&self, cid: &str, day: &str) -> Result<Vec<Value>, String>;
    fn channels(&self) -> Vec<Channel>;
    fn set_channels(&self, ch: Vec<Channel>);
    fn token_present(&self) -> bool;
    fn login_at(&self) -> u64;
    fn last_error(&self) -> String;
}
impl OperatorAdapter for Operator {
    fn name(&self) -> &'static str { "unicom" }
    fn configured(&self) -> bool { Operator::configured(self) }
    fn ensure_login(&self, force: bool) -> Result<String, String> { Operator::ensure_login(self, force) }
    fn heartbeat(&self) -> Result<(), String> { Operator::heartbeat(self) }
    fn signed_url(&self, channel_id: &str) -> Result<String, String> { Operator::signed_url(self, channel_id) }
    fn signed_url_cached(&self, channel_id: &str) -> Option<String> { Operator::signed_url_cached(self, channel_id) }
    fn signed_url_noforce(&self, channel_id: &str) -> Result<String, String> { Operator::signed_url_noforce(self, channel_id) }
    fn fetch_schedule(&self, cid: &str, day: &str) -> Result<Vec<Value>, String> { Operator::fetch_schedule(self, cid, day) }
    fn channels(&self) -> Vec<Channel> { self.channels.lock().unwrap().clone() }
    fn set_channels(&self, ch: Vec<Channel>) { *self.channels.lock().unwrap() = ch; }
    fn token_present(&self) -> bool { self.token.lock().unwrap().is_some() }
    fn login_at(&self) -> u64 { *self.login_at.lock().unwrap() }
    fn last_error(&self) -> String { self.last_error.lock().unwrap().clone() }
}
fn make_operator(cfg: &Cfg) -> Result<Arc<dyn OperatorAdapter>, String> {
    match cfg.get("OPERATOR").map(|s| s.trim().to_lowercase()).as_deref() {
        None | Some("") | Some("unicom") | Some("beijing-unicom") =>
            Ok(Arc::new(Operator::new(cfg.clone()))),
        Some(other) => Err(format!(
            "operator '{}' not implemented yet (only Beijing Unicom is supported; \
             add an OperatorAdapter implementation to support it)", other)),
    }
}

// ---- gateway ----
struct Gateway{
    cfg:Mutex<Cfg>, operator:Arc<dyn OperatorAdapter>, hub:Hub, started:Instant,
    epg:Mutex<(u64,String,u64)>, epg_refreshing:AtomicBool,
    probe_job:Mutex<(bool,u64,u64,Vec<Value>,Option<Instant>,u64,u64)>, live_probe:Mutex<HashMap<String,(Instant,bool)>>,
    backup:Mutex<Vec<Channel>>, backup_meta:Mutex<(String,u64)>, // (source desc, updated_at)
    unicast_cache:Mutex<Option<(Instant,String,String)>>, unicast_gen_lock:Mutex<()>, // (at, host+token key, m3u)
}
// Auto-probe (page open) gate: any cached probe data -> no,
// however old and whether or not something is playing; page
// open/refresh just shows the cache. Only no cached data at
// all (e.g. after restart) auto-probes, even while playing.
// Manual probe (force=true) always re-probes.
fn probe_auto_allowed(has_cache:bool)->bool{ !has_cache }
impl Gateway{
    fn new(cfg:Cfg)->Result<Arc<Self>,String>{
        let operator=make_operator(&cfg)?;
        let iface=cfg_iface(&cfg,"MCAST_IFACE");
        let gw=Arc::new(Gateway{cfg:Mutex::new(cfg.clone()),operator,hub:Hub::new(iface,&cfg),started:Instant::now(),
            epg:Mutex::new((0,String::new(),0)),epg_refreshing:AtomicBool::new(false),
            probe_job:Mutex::new((false,0,0,Vec::new(),None,0,0)),live_probe:Mutex::new(HashMap::new()),
            backup:Mutex::new(Vec::new()),backup_meta:Mutex::new((String::new(),0)),
            unicast_cache:Mutex::new(None),unicast_gen_lock:Mutex::new(())});
        gw.load_caches();
        Ok(gw)
    }
    fn cfg(&self)->Cfg{ self.cfg.lock().unwrap().clone() }
    fn enabled(&self)->bool{ cfg_enabled(&self.cfg()) }
    fn data_path(&self,name:&str)->String{
        format!("{}/{}",self.cfg().get("DATA_DIR").cloned().unwrap_or_else(||"/tmp".into()),name)
    }
    fn load_caches(&self){
        if let Ok(text)=std::fs::read_to_string(self.data_path("channels.json")){
            if let Ok(v)=serde_json::from_str::<Value>(&text){
                if let Some(arr)=v.as_array(){
                    if !arr.is_empty()&&self.operator.channels().is_empty(){
                        let ch:Vec<Channel>=arr.iter().map(Channel::from_json).collect();
                        log(&format!("channels loaded from cache: {}",ch.len()));
                        self.operator.set_channels(ch);
                    }
                }
            }
        }
        if self.operator.channels().is_empty(){
            let imp=import_m3u(&self.cfg().get("IMPORT_M3U").cloned().unwrap_or_default());
            if !imp.is_empty(){ log(&format!("channels imported: {}",imp.len())); self.operator.set_channels(imp); }
        }
        let path=self.data_path("epg.xml");
        if let Ok(xml)=std::fs::read_to_string(&path){
            let at=std::fs::metadata(&path).and_then(|m|m.modified()).ok()
                .and_then(|t|t.duration_since(UNIX_EPOCH).ok()).map(|d|d.as_secs()).unwrap_or(0);
            let n=xml.matches("<programme").count() as u64;
            *self.epg.lock().unwrap()=(at,xml,n);
        }
        // Backup source persisted from LuCI upload / network address;
        // loaded as-is on startup, refreshed only manually.
        if let Ok(text)=std::fs::read_to_string(self.data_path("backup.m3u")){
            let rows=parse_backup_m3u(&text);
            if !rows.is_empty(){
                let at=std::fs::metadata(self.data_path("backup.m3u")).and_then(|m|m.modified()).ok()
                    .and_then(|t|t.duration_since(UNIX_EPOCH).ok()).map(|d|d.as_secs()).unwrap_or(0);
                let src=std::fs::read_to_string(self.data_path("backup-source.txt")).unwrap_or_default();
                log(&format!("backup source loaded: {} lines ({})",rows.len(),src.trim()));
                *self.backup.lock().unwrap()=rows;
                *self.backup_meta.lock().unwrap()=(src.trim().to_string(),at);
            }
        }
    }
    fn backup_status(&self)->Value{
        let rows=self.backup.lock().unwrap();
        let meta=self.backup_meta.lock().unwrap();
        json!({"count":rows.len(),"source":meta.0,"updated_at":meta.1,
            "url":self.cfg().get("BACKUP_M3U_URL").cloned().unwrap_or_default(),
            "channels":rows.iter().map(|c|json!({"name":c.name,"multicast":c.multicast,"url":c.url})).collect::<Vec<_>>()})
    }
    fn set_backup(&self,text:&str,source:&str)->Result<usize,String>{
        let rows=parse_backup_m3u(text);
        if rows.is_empty(){ return Err("m3u 里没有可用源（组播 udp://、rtp:// 或 http 直播源地址）".into()); }
        let dir=self.cfg().get("DATA_DIR").cloned().unwrap_or_default();
        let _=std::fs::create_dir_all(&dir);
        std::fs::write(self.data_path("backup.m3u"),text).map_err(|e|e.to_string())?;
        let _=std::fs::write(self.data_path("backup-source.txt"),source);
        let n=rows.len();
        *self.backup.lock().unwrap()=rows;
        *self.backup_meta.lock().unwrap()=(source.to_string(),now_s());
        log(&format!("backup source updated: {} lines from {}",n,source));
        Ok(n)
    }
    fn clear_backup(&self){
        *self.backup.lock().unwrap()=Vec::new();
        *self.backup_meta.lock().unwrap()=(String::new(),0);
        let _=std::fs::remove_file(self.data_path("backup.m3u"));
        let _=std::fs::remove_file(self.data_path("backup-source.txt"));
        log("backup source cleared");
    }
    fn save_channel_cache(&self){
        let dir=self.cfg().get("DATA_DIR").cloned().unwrap_or_default();
        let _=std::fs::create_dir_all(&dir);
        let rows:Vec<Value>=self.operator.channels().iter().map(|c|c.to_json()).collect();
        if let Err(e)=std::fs::write(self.data_path("channels.json"),Value::Array(rows).to_string()){
            log(&format!("channel cache save failed: {}",e));
        }
    }
    fn channels(&self,refresh:bool)->Vec<Channel>{
        if !self.enabled(){ return self.operator.channels(); }
        if refresh||self.operator.channels().is_empty(){
            match self.operator.ensure_login(refresh){
                Ok(_)=>self.save_channel_cache(),
                Err(e)=>log(&format!("channel refresh failed, serving cache: {}",e)),
            }
        }
        self.operator.channels()
    }
    fn login_and_warm(self:&Arc<Self>){
        let gw=self.clone();
        std::thread::spawn(move||gw.probe_merged_loop());
        // Ring LRU reaper: free stopped groups' rings beyond the 3
        // most recent even when nobody subscribes again.
        let gw=self.clone();
        std::thread::spawn(move||loop{
            std::thread::sleep(Duration::from_secs(5));
            gw.hub.prune_idle();
        });
        if !self.enabled(){ log("iptv-gateway is disabled; admin page only, no operator login"); return; }
        match self.operator.ensure_login(false){
            Ok(_)=>{ self.save_channel_cache();
                if now_s()-self.epg.lock().unwrap().0>6*3600{
                    let gw=self.clone(); std::thread::spawn(move||gw.refresh_epg());
                } }
            Err(e)=>log_error(&format!("login failed: {}",e)),
        }
    }
    fn playlist(&self,host:&str,token:&str,symbolic:Option<bool>)->String{
        let cfg=self.cfg(); let port=cfg_int(&cfg,"PORT",7090);
        let prefix=if token.is_empty(){String::new()}else{format!("/t/{}",pct_encode(token))};
        let mut lines=vec![format!("#EXTM3U x-tvg-url=\"http://{}:{}{}/epg.xml\"",host,port,prefix)];
        let entries=if cfg.get("MERGE_CHANNELS").map(|s|s=="1").unwrap_or(true){
            merge_channels(&self.channels(false))
        }else{
            self.channels(false).into_iter().filter(|c|!c.multicast.is_empty()).map(|c|(c.clone(),vec![c])).collect()
        };
        // Symbolic play is its own switch, independent of TOKEN_MODE:
        // on -> /play/<key> (with /t/<token> prefix only when this
        // playlist was fetched with a token; LAN no-token stays plain
        // /play/), off -> direct multicast URL. Explicit ?symbolic=
        // still overrides per request.
        let symbolic_opt=symbolic;
        let symbolic=symbolic_enabled(&cfg,symbolic);
        for (primary,cands) in entries{
            let catch=if primary.timeshift&&!primary.id.is_empty(){
                format!(" catchup=\"default\" catchup-source=\"http://{}:{}{}/tv?ch={}&b={{utc:YmdHMS}}&e={{utcend:YmdHMS}}\"",host,port,prefix,primary.id)
            }else{String::new()};
            let display=&cands[0].name;
            let logo=logo_url(&host,port,&prefix,&cands[0]);
            let logo_attr=if logo.is_empty(){String::new()}else{format!(" tvg-logo=\"{}\"",logo)};
            lines.push(format!("#EXTINF:-1 tvg-id=\"{}\" tvg-name=\"{}\"{} quality=\"{}\" group-title=\"{}\"{} ,{}",
                primary.epg_name,primary.epg_name,logo_attr,quality_label(display),primary.group,catch,display).replace(" ,",","));
            // Channels with a backup line always go through /play/ so
            // the gateway can switch to the backup when the primary
            // carries no data (and back once it recovers).
            let has_backup=!backup_for(&cands,&self.backup.lock().unwrap()).is_empty();
            // Builtin live always goes through /play/: primary
            // multicast first, then the operator unicast (signed
            // RTSP from login) when multicast carries no data,
            // then user backup lines. Explicit ?symbolic=0 keeps
            // direct multicast; rtp2httpd mode keeps direct too.
            let builtin=!cfg.get("LIVE_MODE").map(|s|s=="rtp2httpd").unwrap_or(false);
            if symbolic||has_backup||(builtin&&symbolic_opt.is_none()){
                lines.push(format!("http://{}:{}{}/play/{}",host,port,prefix,pct_encode(&channel_key(&primary))));
                continue;
            }
            let chosen=if cands.len()>1{self.chosen_line(&cands)}else{primary.clone()};
            if cfg.get("LIVE_MODE").map(|s|s=="rtp2httpd").unwrap_or(false){
                lines.push(format!("http://{}:{}/udp/{}{}",host,cfg_int(&cfg,"RTP2HTTPD_PORT",5140),chosen.multicast,
                    if chosen.fcc.is_empty(){String::new()}else{format!("?fcc={}",chosen.fcc)}));
            }else{
                lines.push(format!("http://{}:{}{}/udp/{}",host,port,prefix,chosen.multicast));
            }
        }
        lines.join("\n")+"\n"
    }
    fn chosen_line(&self,cands:&[Channel])->Channel{
        let cache=self.live_probe.lock().unwrap();
        for c in cands{
            match cache.get(&c.multicast){ None=>return c.clone(), Some((_,true))=>return c.clone(), _=>{} }
        }
        cands[0].clone()
    }
    fn probe_merged_loop(&self){
        loop{
            // Shared with full-probe results (live_probe): fresh
            // entries are reused, playback and a running full probe
            // are never competed with for multicast allowance, and
            // lower lines are only probed when higher ones are dead.
            if self.enabled()&&ACTIVE_STREAMS.load(Ordering::SeqCst)==0
                &&!self.probe_job.lock().unwrap().0{
                for (_,cands) in merge_channels(&self.operator.channels()){
                    if cands.len()<2{continue;}
                    for c in cands{
                        if ACTIVE_STREAMS.load(Ordering::SeqCst)>0{break;}
                        let cached=self.live_probe.lock().unwrap().get(&c.multicast).cloned();
                        let ok=match cached{
                            Some((t,ok)) if t.elapsed()<Duration::from_secs(PROBE_CACHE_SECS)=>ok,
                            _=>{
                                let ok=parse_multicast(&c.multicast).map(|(a,p)|
                                    probe_multicast(&a,p,&self.hub.iface,1.5,20)["ok"].as_bool().unwrap_or(false)).unwrap_or(false);
                                self.live_probe.lock().unwrap().insert(c.multicast.clone(),(Instant::now(),ok));
                                ok
                            }
                        };
                        if ok{break;}
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(600));
        }
    }
    fn pick_live(&self,channel_id:&str)->Option<Channel>{
        for (primary,cands) in merge_channels(&self.channels(false)){
            if primary.id!=channel_id&&cands.iter().all(|c|c.id!=channel_id){continue;}
            // primary lines first (resolution order), backup lines
            // after (their own resolution order); a recovered primary
            // is picked again because it is always probed first.
            let mut all=cands.clone();
            all.extend(backup_for(&cands,&self.backup.lock().unwrap()));
            if all.len()==1{return Some(all[0].clone());}
            let mut http_backup:Option<Channel>=None;
            for c in &all{
                if c.multicast.is_empty(){
                    if http_backup.is_none(){http_backup=Some(c.clone());}
                    continue;
                }
                let cached=self.live_probe.lock().unwrap().get(&c.multicast).cloned();
                let ok=match cached{ Some((t,ok)) if t.elapsed()<Duration::from_secs(PROBE_CACHE_SECS)=>ok,
                    _=>{ let ok=parse_multicast(&c.multicast).map(|(a,p)|
                            probe_multicast(&a,p,&self.hub.iface,1.5,20)["ok"].as_bool().unwrap_or(false)).unwrap_or(false);
                        self.live_probe.lock().unwrap().insert(c.multicast.clone(),(Instant::now(),ok)); ok } };
                if ok{ log(&format!("live pick {} -> {} {} (of {} lines)",primary.name,c.name,c.multicast,all.len())); return Some(c.clone()); }
                log(&format!("live pick {}: {} no traffic, trying lower",primary.name,c.name));
            }
            if let Some(h)=http_backup{
                log(&format!("live pick {} -> http backup {} {}",primary.name,h.name,h.url));
                return Some(h);
            }
            return Some(cands[0].clone());
        } None
    }
    fn multicast_m3u(&self,host:&str,token:&str)->String{
        let cfg=self.cfg(); let port=cfg_int(&cfg,"PORT",7090);
        let prefix=if token.is_empty(){String::new()}else{format!("/t/{}",pct_encode(token))};
        let mut lines=vec!["#EXTM3U".to_string()];
        for c in self.channels(false){ if c.multicast.is_empty(){continue;}
            lines.push(format!("#EXTINF:-1 tvg-id=\"{}\" tvg-name=\"{}\" group-title=\"{}\",{}",c.epg_name,c.epg_name,c.group,c.name));
            lines.push(format!("http://{}:{}{}/udp/{}",host,port,prefix,c.multicast));
        }
        lines.join("\n")+"\n"
    }
    // 直播源订阅/导出: signed RTSP live URL per channel (the same
    // operator unicast the gateway falls back to), as a plain m3u
    // the player can subscribe to or the user can download.
    // Signed URLs expire, so this is regenerated on subscription
    // refresh; a 120s whole-file cache + single-flight keep a
    // player refresh burst from re-signing every channel at once.
    // Only timeshift channels have a signed live URL; channels the
    // operator refuses to sign are skipped and counted in the log.
    fn unicast_m3u(&self,host:&str,token:&str)->Result<String,String>{
        let key=format!("{}|{}",host,token);
        if let Some((at,k,body))=&*self.unicast_cache.lock().unwrap(){
            if *k==key&&at.elapsed()<Duration::from_secs(120){return Ok(body.clone());}
        }
        let _gen=self.unicast_gen_lock.lock().unwrap();
        if let Some((at,k,body))=&*self.unicast_cache.lock().unwrap(){
            if *k==key&&at.elapsed()<Duration::from_secs(120){return Ok(body.clone());}
        }
        let cfg=self.cfg(); let port=cfg_int(&cfg,"PORT",7090);
        let prefix=if token.is_empty(){String::new()}else{format!("/t/{}",pct_encode(token))};
        let entries=if cfg.get("MERGE_CHANNELS").map(|s|s=="1").unwrap_or(true){
            merge_channels(&self.channels(false))
        }else{
            self.channels(false).into_iter().filter(|c|!c.multicast.is_empty()).map(|c|(c.clone(),vec![c])).collect()
        };
        let mut lines=vec![format!("#EXTM3U x-tvg-url=\"http://{}:{}{}/epg.xml\"",host,port,prefix)];
        let (mut ok,mut skipped,mut failed,mut relogin_done)=(0u32,0u32,0u32,false);
        for (primary,cands) in entries{
            let Some(uc)=cands.iter().find(|c|c.timeshift&&!c.id.is_empty()) else{ skipped+=1; continue; };
            // Pace real getPlayURL fetches (concurrent/dense calls
            // made the operator drop connections during probing);
            // cache hits need no pacing.
            let url=match self.operator.signed_url_cached(&uc.id){
                Some(u)=>Ok(u),
                None=>{
                    let r=self.operator.signed_url_noforce(&uc.id);
                    std::thread::sleep(Duration::from_millis(120));
                    match r{
                        Err(_) if !relogin_done=>{
                            relogin_done=true;
                            let _=self.operator.ensure_login(true);
                            let r2=self.operator.signed_url_noforce(&uc.id);
                            std::thread::sleep(Duration::from_millis(120));
                            r2
                        }
                        other=>other,
                    }
                }
            };
            match url{
                Ok(u)=>{
                    let display=&cands[0].name;
                    let logo=logo_url(host,port,&prefix,&cands[0]);
                    let logo_attr=if logo.is_empty(){String::new()}else{format!(" tvg-logo=\"{}\"",logo)};
                    lines.push(format!("#EXTINF:-1 tvg-id=\"{}\" tvg-name=\"{}\"{} quality=\"{}\" group-title=\"{}\",{}",
                        primary.epg_name,primary.epg_name,logo_attr,quality_label(display),primary.group,display));
                    lines.push(u);
                    ok+=1;
                }
                Err(e)=>{ failed+=1; log(&format!("unicast export: {} signed url failed: {}",uc.name,e)); }
            }
        }
        log(&format!("unicast m3u generated: {} signed, {} no-unicast skipped, {} sign failed",ok,skipped,failed));
        // All signings failed (e.g. operator login unreachable):
        // surface an error and do not cache the empty list, so the
        // next subscription refresh retries immediately.
        if ok==0&&failed>0{ return Err(format!("unicast signing failed for all {} channels (operator login unreachable?)",failed)); }
        let body=lines.join("\n")+"\n";
        *self.unicast_cache.lock().unwrap()=Some((Instant::now(),key,body.clone()));
        Ok(body)
    }
    fn multicast_csv(&self)->String{
        let mut out="number,name,group,channel_id,multicast,udp_url,timeshift\n".to_string();
        for c in self.channels(false){ if c.multicast.is_empty(){continue;}
            out.push_str(&format!("{},{},{},{},{},udp://@{},{}\n",c.number,c.name,c.group,c.id,c.multicast,c.multicast,if c.timeshift{1}else{0}));
        } out
    }
    fn epg_xml(self:&Arc<Self>)->String{
        if !self.enabled(){ return self.epg.lock().unwrap().1.clone(); }
        if now_s()-self.epg.lock().unwrap().0>6*3600{
            if !self.epg.lock().unwrap().1.is_empty(){
                let gw=self.clone(); std::thread::spawn(move||gw.refresh_epg());
            }else{ self.refresh_epg(); }
        }
        self.epg.lock().unwrap().1.clone()
    }
    fn refresh_epg(&self){
        if !self.enabled(){return;}
        if self.epg_refreshing.swap(true,Ordering::SeqCst){return;}
        let _guard=scopeguard(||self.epg_refreshing.store(false,Ordering::SeqCst));
        let cfg=self.cfg();
        let before=cfg_int(&cfg,"EPG_DAYS_BEFORE",7); let after=cfg_int(&cfg,"EPG_DAYS_AFTER",1);
        let days:Vec<String>=(-before..=after).map(|i|date_offset(i)).collect();
        let chans:Vec<(String,String)>=self.channels(false).into_iter().filter(|c|!c.id.is_empty()).map(|c|(c.epg_name,c.id)).collect();
        let mut by_name:Vec<(String,Vec<String>)>=Vec::new();
        for (name,_) in &chans{ if !by_name.iter().any(|(n,_)|n==name){ by_name.push((name.clone(),Vec::new())); } }
        // fetch with 8 workers
        let tasks:Vec<(String,String,String)>=chans.iter().flat_map(|(n,cid)|days.iter().map(move|d|(n.clone(),cid.clone(),d.clone()))).collect();
        let (tx,rx)=mpsc::channel::<(String,Vec<String>)>();
        let queue=Arc::new(Mutex::new(tasks.into_iter()));
        let mut handles=Vec::new();
        for _ in 0..8{
            let (tx,queue,op)=(tx.clone(),queue.clone(),self.operator.clone());
            handles.push(std::thread::spawn(move||loop{
                let task={queue.lock().unwrap().next()};
                let Some((name,cid,day))=task else{break};
                let mut rows=Vec::new();
                if let Ok(sched)=op.fetch_schedule(&cid,&day){
                    for s in sched{
                        let title=s["title"].as_str().or_else(||s["programname"].as_str()).unwrap_or("");
                        if title.is_empty(){continue;}
                        let st:String=s["starttime"].as_str().unwrap_or("").chars().filter(|c|c.is_ascii_digit()).collect();
                        let et:String=s["endtime"].as_str().unwrap_or("").chars().filter(|c|c.is_ascii_digit()).collect();
                        if st.len()!=14||et.len()!=14{continue;}
                        rows.push(format!("<programme start=\"{} +0800\" stop=\"{} +0800\" channel=\"{}\"><title>{}</title></programme>",
                            st,et,xml_escape(&name),xml_escape(title)));
                    }
                }
                let _=tx.send((name,rows));
            }));
        }
        drop(tx);
        for (name,rows) in rx{
            if let Some(e)=by_name.iter_mut().find(|(n,_)|*n==name){ e.1.extend(rows); }
        }
        for h in handles{let _=h.join();}
        // layer 2: same-base HD inheritance
        let snapshot=by_name.clone();
        for (name,rows) in by_name.iter_mut(){
            if !rows.is_empty(){continue;}
            let base=channel_base_name(name);
            for (other,orows) in &snapshot{
                if !orows.is_empty()&&channel_base_name(other)==base&&other!=name{
                    *rows=orows.iter().map(|r|r.replace(&format!("channel=\"{}\"",xml_escape(other)),
                        &format!("channel=\"{}\"",xml_escape(name)))).collect();
                    log(&format!("epg fill {} <- {} ({} programmes, same-base HD guide)",name,other,rows.len()));
                    break;
                }
            }
        }
        // layer 3: pp.xml
        let empty:Vec<String>=by_name.iter().filter(|(_,r)|r.is_empty()).map(|(n,_)|n.clone()).collect();
        let pp_url=cfg.get("PP_EPG_URL").cloned().unwrap_or_default();
        if !empty.is_empty()&&!pp_url.is_empty(){
            match fetch_pp(&pp_url){
                Ok(pp)=>{
                    let norm=|x:&str|x.chars().filter(|c|!matches!(c,'-'|'+'|'＋'|' ')).collect::<String>().to_uppercase();
                    let want:HashMap<String,String>=empty.iter().map(|n|(norm(n),n.clone())).collect();
                    let mut got=0;
                    for cap in pp_programmes(&pp){
                        if let Some(name)=want.get(&norm(&cap.0)){
                            if let Some(e)=by_name.iter_mut().find(|(n,_)|n==name){
                                e.1.push(format!("<programme start=\"{} +0800\" stop=\"{} +0800\" channel=\"{}\"><title>{}</title></programme>",
                                    cap.1,cap.2,xml_escape(name),xml_escape(&cap.3)));
                                got+=1;
                            }
                        }
                    }
                    if got>0{ log(&format!("epg pp.xml fill: {} programmes from {}",got,pp_url)); }
                }
                Err(e)=>log(&format!("epg pp.xml fill failed: {}",e)),
            }
        }
        let programmes:u64=by_name.iter().map(|(_,r)|r.len() as u64).sum();
        if programmes==0{
            log(&format!("epg refresh got 0 programmes; keeping previous cache ({} programmes)",self.epg.lock().unwrap().2));
            return;
        }
        let mut out=vec!["<?xml version=\"1.0\" encoding=\"UTF-8\"?>".to_string(),"<tv>".into()];
        for (name,_) in &by_name{
            out.push(format!("<channel id=\"{}\"><display-name>{}</display-name></channel>",xml_escape(name),xml_escape(name)));
        }
        for (_,rows) in &by_name{ out.extend(rows.iter().cloned()); }
        out.push("</tv>".into());
        let xml=out.join("\n");
        *self.epg.lock().unwrap()=(now_s(),xml.clone(),programmes);
        let _=std::fs::create_dir_all(cfg.get("DATA_DIR").cloned().unwrap_or_default());
        let _=std::fs::write(self.data_path("epg.xml"),xml);
        log(&format!("epg built: {} programmes",programmes));
    }
    // Unicast (直播源) probe: signed RTSP live URL (no playseek),
    // open + first TS batch, then TEARDOWN. Hard 8s cap via a
    // worker thread so a dead RTSP server cannot stall the probe
    // job (Rtsp read timeouts are 30s, tuned for playback).
    fn probe_unicast(self:&Arc<Self>,channel_id:&str)->Value{
        let gw=self.clone(); let id=channel_id.to_string();
        let (tx,rx)=mpsc::channel();
        std::thread::spawn(move||{
            let t0=Instant::now();
            let r=(||->Result<usize,String>{
                let cfg=gw.cfg();
                // Pace signed-url fetches: 3 concurrent
                // getPlayURL calls made the operator server drop
                // connections (EOF), false-negativing ~1/3 of
                // unicast probes. Serialize + 120ms spacing;
                // the RTSP pull itself stays concurrent.
                static SIGNED_GATE:std::sync::OnceLock<Mutex<()>>=std::sync::OnceLock::new();
                let url={
                    let _g=SIGNED_GATE.get_or_init(||Mutex::new(())).lock().unwrap();
                    let u=gw.operator.signed_url(&id);
                    std::thread::sleep(Duration::from_millis(120));
                    u?
                };
                let mut rtsp=Rtsp::open(&url,&cfg_iface(&cfg,"RTSP_IFACE"))?;
                let mut batch:Vec<u8>=Vec::with_capacity(65536);
                let ok=rtsp.next_batch(&mut batch);
                let n=batch.len(); rtsp.close();
                if ok&&n>0{Ok(n)}else{Err("no unicast data".into())}
            })();
            let _=tx.send(match r{
                Ok(n)=>json!({"ok":true,"bytes":n,"ms":t0.elapsed().as_millis() as u64}),
                Err(e)=>json!({"ok":false,"bytes":0,"ms":t0.elapsed().as_millis() as u64,
                    "error":if e.contains("DESCRIBE")||e.contains("SETUP")||e.contains("PLAY")||e.contains("no unicast"){e}else{"signed url failed".into()}}),
            });
        });
        rx.recv_timeout(Duration::from_secs(8))
            .unwrap_or_else(|_|json!({"ok":false,"bytes":0,"ms":8000,"error":"unicast probe timeout"}))
    }
    // force=false (page open/refresh): if any cached probe data
    // exists in memory, never re-probe -- just show the cache,
    // however old. Only no cached data at all (e.g. after
    // restart) auto-probes, even while playing, otherwise the
    // channel status stays 0/0 until the user clicks manually.
    // force=true (manual button) always re-probes. Results land
    // in live_probe too, shared with merged-line selection.
    fn start_probe_all(self:&Arc<Self>,_seconds:f64,force:bool)->bool{
        if !self.enabled(){return false;}
        {
            let mut job=self.probe_job.lock().unwrap();
            if job.0{return false;}
            if !force&&!probe_auto_allowed(!job.3.is_empty()){return false;}
            let mut seen=HashSet::new(); let mut targets=Vec::new();
            for c in self.channels(false){
                if !c.multicast.is_empty()&&seen.insert(c.multicast.clone()){
                    targets.push((c.name,c.multicast,c.id,c.timeshift));
                }
            }
            // Two status columns, probed in parallel: 组播 (every
            // channel) and 直播/单播 (timeshift channels only --
            // the signed RTSP live edge exists only for those).
            let uni_total=targets.iter().filter(|t|t.3&&!t.2.is_empty()).count();
            let gen=job.5+1;
            *job=(true,0,(targets.len()+uni_total) as u64,Vec::new(),None,gen,0);
            self.hub.stop_idle();
            let gw=self.clone();
            std::thread::spawn(move||{
                // Python-parity fast probe: 3 concurrent, joins spaced
                // 0.45s apart (denser joins exhaust the operator group
                // allowance and false-negative), live channels early-stop
                // after 3 TS packets, dead ones time out at 1.2s.
                let targets=Arc::new(targets);
                let next=Arc::new(AtomicUsize::new(0));
                let join_gate=Arc::new(Mutex::new(Instant::now()));
                let mut workers=Vec::new();
                for _ in 0..3{
                    let (gw,targets,next,join_gate)=(gw.clone(),targets.clone(),next.clone(),join_gate.clone());
                    workers.push(std::thread::spawn(move||{
                        loop{
                            let i=next.fetch_add(1,Ordering::SeqCst);
                            if i>=targets.len(){break;}
                            let (name,mcast,_,_)=&targets[i];
                            {
                                let mut gate=join_gate.lock().unwrap();
                                let now=Instant::now();
                                if *gate>now{ std::thread::sleep(*gate-now); }
                                *gate=Instant::now()+Duration::from_millis(450);
                            }
                            let mut result=match parse_multicast(mcast){
                                Some((a,p))=>probe_multicast(&a,p,&gw.hub.iface,1.2,3),
                                None=>json!({"addr":mcast,"ok":false}),
                            };
                            result["name"]=json!(name); result["kind"]=json!("mcast");
                            gw.live_probe.lock().unwrap().insert(mcast.clone(),
                                (Instant::now(),result["ok"].as_bool().unwrap_or(false)));
                            let mut job=gw.probe_job.lock().unwrap();
                            job.6+=1; result["_seq"]=json!(job.6);
                            job.3.push(result); job.1+=1;
                        }
                    }));
                }
                // Unicast workers run concurrently with multicast
                // joins (independent paths); 3 at a time so the
                // operator RTSP session count stays small.
                let uni_targets:Vec<(String,String,String)>=targets.iter()
                    .filter(|t|t.3&&!t.2.is_empty())
                    .map(|t|(t.0.clone(),t.1.clone(),t.2.clone())).collect();
                let uni_targets=Arc::new(uni_targets);
                let uni_next=Arc::new(AtomicUsize::new(0));
                let mut uni_workers=Vec::new();
                for _ in 0..3{
                    let (gw,uni_targets,uni_next)=(gw.clone(),uni_targets.clone(),uni_next.clone());
                    uni_workers.push(std::thread::spawn(move||{
                        loop{
                            let i=uni_next.fetch_add(1,Ordering::SeqCst);
                            if i>=uni_targets.len(){break;}
                            let (name,mcast,id)=&uni_targets[i];
                            let mut result=gw.probe_unicast(id);
                            result["name"]=json!(name); result["addr"]=json!(mcast);
                            result["kind"]=json!("uni");
                            let mut job=gw.probe_job.lock().unwrap();
                            job.6+=1; result["_seq"]=json!(job.6);
                            job.3.push(result); job.1+=1;
                        }
                    }));
                }
                for w in workers{ let _=w.join(); }
                for w in uni_workers{ let _=w.join(); }
                let uni_failed:Vec<(String,String,String)>={
                    let job=gw.probe_job.lock().unwrap();
                    job.3.iter().filter(|r|r["kind"]=="uni"&&!r["ok"].as_bool().unwrap_or(false))
                        .filter_map(|r|uni_targets.iter().find(|t|t.1==r["addr"].as_str().unwrap_or("")).cloned())
                        .collect()
                };
                for (name,mcast,id) in &uni_failed{
                    let mut result=gw.probe_unicast(id);
                    result["name"]=json!(name); result["addr"]=json!(mcast);
                    result["kind"]=json!("uni");
                    let mut job=gw.probe_job.lock().unwrap();
                    job.6+=1; result["_seq"]=json!(job.6);
                    if let Some(slot)=job.3.iter_mut().find(|r|r["addr"]==result["addr"]&&r["kind"]=="uni"){ *slot=result; }
                }
                // One retry pass over failures: recently-left groups
                // linger in the operator table and false-negative live
                // channels on the first pass.
                let failed:Vec<(String,String)>={
                    let job=gw.probe_job.lock().unwrap();
                    job.3.iter().filter(|r|r["kind"]=="mcast"&&!r["ok"].as_bool().unwrap_or(false))
                        .map(|r|(r["name"].as_str().unwrap_or("").into(),r["addr"].as_str().unwrap_or("").into()))
                        .collect()
                };
                for (name,mcast) in &failed{
                    {
                        let mut gate=join_gate.lock().unwrap();
                        let now=Instant::now();
                        if *gate>now{ std::thread::sleep(*gate-now); }
                        *gate=Instant::now()+Duration::from_millis(450);
                    }
                    let mut result=match parse_multicast(mcast){
                        Some((a,p))=>probe_multicast(&a,p,&gw.hub.iface,2.0,3),
                        None=>json!({"addr":mcast,"ok":false}),
                    };
                    result["name"]=json!(name); result["kind"]=json!("mcast");
                    gw.live_probe.lock().unwrap().insert(mcast.clone(),
                        (Instant::now(),result["ok"].as_bool().unwrap_or(false)));
                    let mut job=gw.probe_job.lock().unwrap();
                    job.6+=1; result["_seq"]=json!(job.6);
                    if let Some(slot)=job.3.iter_mut().find(|r|r["addr"]==result["addr"]&&r["kind"]=="mcast"){ *slot=result; }
                }
                let mut job=gw.probe_job.lock().unwrap(); job.0=false; job.4=Some(Instant::now());
                let ok=job.3.iter().filter(|r|r["kind"]=="mcast"&&r["ok"].as_bool().unwrap_or(false)).count();
                let uni_ok=job.3.iter().filter(|r|r["kind"]=="uni"&&r["ok"].as_bool().unwrap_or(false)).count();
                let uni_n=job.3.iter().filter(|r|r["kind"]=="uni").count();
                log(&format!("probe all done: multicast {}/{} alive, unicast {}/{} alive",ok,targets.len(),uni_ok,uni_n));
            });
        } true
    }
    fn probe_status(&self,since:u64,gen:u64)->Value{
        let job=self.probe_job.lock().unwrap();
        // Incremental: only results newer than the client's seq;
        // generation mismatch (new run) returns everything.
        let results:Vec<Value>=job.3.iter()
            .filter(|r|gen!=job.5||r["_seq"].as_u64().unwrap_or(0)>since)
            .cloned().collect();
        json!({"running":job.0,"done":job.1,"total":job.2,"results":results,
            "generation":job.5,"seq":job.6,
            "cached_age_s":job.4.map(|t|t.elapsed().as_secs())})
    }
    fn status(&self)->Value{
        let cfg=self.cfg(); let channels=self.operator.channels();
        let epg=self.epg.lock().unwrap();
        let job=self.probe_job.lock().unwrap();
        json!({
            "version":VERSION,"enabled":self.enabled(),"uptime_s":self.started.elapsed().as_secs(),
            "configured":self.operator.configured(),
            "logged_in":self.enabled()&&self.operator.token_present(),
            "login_age_s":if self.operator.login_at()>0{json!(now_s()-self.operator.login_at())}else{Value::Null},
            "last_error":self.operator.last_error(),
            "channels":channels.len(),
            "catchup_channels":channels.iter().filter(|c|c.timeshift).count(),
            "multicast_channels":channels.iter().filter(|c|!c.multicast.is_empty()).count(),
            "live_mode":cfg.get("LIVE_MODE"),"catchup_mode":cfg.get("CATCHUP_MODE"),
            "upstream_iface":cfg.get("UPSTREAM_IFACE"),
            "mcast_iface":cfg_iface(&cfg,"MCAST_IFACE"),"fcc_iface":cfg_iface(&cfg,"FCC_IFACE"),"rtsp_iface":cfg_iface(&cfg,"RTSP_IFACE"),
            "interfaces":list_ifaces(),
            "upstream_ip":iface_ipv4(cfg.get("UPSTREAM_IFACE").map(|s|s.as_str()).unwrap_or("")),
            "port":cfg_int(&cfg,"PORT",7090),"token_set":cfg.get("TOKEN").map(|v|!v.is_empty()).unwrap_or(false),
            "operator":detect_operator(&cfg),
            "epg_programmes":epg.2,
            "epg_age_s":if epg.0>0{json!(now_s()-epg.0)}else{Value::Null},
            "active_multicast":self.hub.stats(),"active_streams":ACTIVE_STREAMS.load(Ordering::SeqCst),"max_clients":cfg_int(&cfg,"MAX_CLIENTS",10),"workers":cfg_int(&cfg,"WORKERS",2),
            "probe_job":{"running":job.0,"done":job.1,"total":job.2},"backup_lines":self.backup.lock().unwrap().len(),
        })
    }
}
impl Gateway{
    // IPTV Gateway's own relay status: builtin clients, bandwidth,
    // cumulative traffic, uptime, version and worker threads.
    fn relay_status(&self)->Value{
        let cfg=self.cfg();
        let clients:Vec<Arc<ClientStat>>=RELAY_CLIENTS.lock().unwrap().clone();
        let mut total_bw=0f64;
        let rows:Vec<Value>=clients.iter().map(|c|{
            let bw=stat_bandwidth(c); total_bw+=bw;
            let (dev_name,dev_mac)=device_info(&c.client);
            json!({
                "id":c.id,
                "clientAddr":c.client,
                "deviceName":dev_name,
                "deviceIcon":if device_icon_path(&dev_mac).is_some(){format!("/api/device-icon/{}",dev_mac)}else{String::new()},
                "serviceUrl":c.service.lock().unwrap().clone(),
                "state":c.state.lock().unwrap().clone(),
                "durationMs":c.started.elapsed().as_millis() as u64,
                "currentBandwidth":bw,
                "bytesSent":c.bytes.load(Ordering::Relaxed),
                "queueBytes":c.queue.load(Ordering::Relaxed),
                "queueCap":c.queue_cap.load(Ordering::Relaxed),
                "queuePeakBytes":c.queue_peak.load(Ordering::Relaxed),
                "droppedBytes":c.dropped.load(Ordering::Relaxed),
            })
        }).collect();
        let names:std::collections::HashMap<String,String>=self.channels(false).into_iter()
            .filter(|c|!c.multicast.is_empty()).map(|c|(c.multicast,c.name)).collect();
        let order:Vec<String>=clients.iter().filter_map(|c|{
            let svc=c.service.lock().unwrap().clone();
            svc.split("udp://").nth(1).map(|a|a.trim().to_string())
        }).collect();
        let (group_rows,pool_used,pool_total,recv_bw,recv_bytes)=self.hub.relay_groups(&names,&order);
        let pid=std::process::id();
        let mut workers=vec![
            json!({
                "label":format!("短请求工作线程 ×{}（PID {}）",cfg_int(&cfg,"WORKERS",2).clamp(1,64),pid),"name":"短请求工作线程","sub":format!("工作线程 ×{} · PID {}",cfg_int(&cfg,"WORKERS",2).clamp(1,64),pid),"droppedBytes":0,
                "activeClients":ACTIVE_REQUESTS.load(Ordering::SeqCst),
                "currentBandwidth":0,"totalBytes":0,
                "poolUsedKb":pool_used,"poolTotalKb":pool_total,
                "sendTotal":Value::Null,"sendEagain":Value::Null,"sendBatch":Value::Null,
            }),
            json!({
                "label":format!("内置中继线程（PID {}）",pid),"name":"内置中继","sub":format!("工作进程 PID {}",pid),"droppedBytes":clients.iter().map(|c|c.dropped.load(Ordering::Relaxed)).sum::<u64>(),
                "activeClients":clients.len(),
                "currentBandwidth":total_bw,
                "totalBytes":RELAY_TOTAL_BYTES.load(Ordering::Relaxed),
                "poolUsedKb":pool_used,"poolTotalKb":pool_total,
                "sendTotal":RELAY_SEND_CALLS.load(Ordering::Relaxed),
                "sendEagain":RELAY_EAGAIN.load(Ordering::Relaxed),
                "sendBatch":RELAY_BATCHES.load(Ordering::Relaxed),
            }),
        ];
        if !group_rows.is_empty(){
            workers.push(json!({
                "label":format!("组播接收线程 ×{}（PID {}）",group_rows.len(),pid),"name":"组播接收","sub":format!("接收线程 ×{} · PID {}",group_rows.len(),pid),"droppedBytes":group_rows.iter().map(|r|r["droppedBytes"].as_u64().unwrap_or(0)).sum::<u64>(),
                "activeClients":group_rows.iter().map(|r|r["activeClients"].as_u64().unwrap_or(0)).sum::<u64>(),
                "currentBandwidth":recv_bw,"totalBytes":recv_bytes,
                "poolUsedKb":pool_used,"poolTotalKb":pool_total,
                "sendTotal":Value::Null,"sendEagain":Value::Null,"sendBatch":Value::Null,
            }));
            workers.extend(group_rows);
        }
        json!({
            "totalClients":clients.len(),
            "maxClients":cfg_int(&cfg,"MAX_CLIENTS",10),
            "totalBandwidth":total_bw,
            "totalBytesSent":RELAY_TOTAL_BYTES.load(Ordering::Relaxed),
            "uptimeMs":self.started.elapsed().as_millis() as u64,
            "version":VERSION,
            "clients":rows,"disconnected":RELAY_DISCONNECTED.lock().unwrap().iter().map(|r|{
                let mut r=r.clone();
                let (n,m)=device_info(r["clientAddr"].as_str().unwrap_or(""));
                r["deviceName"]=json!(n);
                r["deviceIcon"]=json!(if device_icon_path(&m).is_some(){format!("/api/device-icon/{}",m)}else{String::new()});
                r
            }).collect::<Vec<_>>(),"workers":workers,
        })
    }
}
fn scopeguard<F:FnOnce()>(f:F)->impl Drop{ struct G<F:FnOnce()>(Option<F>); impl<F:FnOnce()> Drop for G<F>{fn drop(&mut self){if let Some(f)=self.0.take(){f();}}} G(Some(f)) }
fn date_offset(offset:i64)->String{
    let t=now_s() as i64+offset*86400;
    let mut tm:libc::tm=unsafe{std::mem::zeroed()};
    unsafe{libc::localtime_r(&t,&mut tm);}
    format!("{:04}{:02}{:02}",tm.tm_year+1900,tm.tm_mon+1,tm.tm_mday)
}
fn fetch_pp(url:&str)->Result<String,String>{
    let resp=ureq::get(url).set("User-Agent","Mozilla/5.0").timeout(Duration::from_secs(20))
        .call().map_err(|e|e.to_string())?;
    let mut raw=Vec::new();
    resp.into_reader().take(64*1024*1024).read_to_end(&mut raw).map_err(|e|e.to_string())?;
    if url.ends_with(".gz"){
        let mut dec=flate2::read::GzDecoder::new(&raw[..]);
        let mut s=String::new(); dec.read_to_string(&mut s).map_err(|e|e.to_string())?; return Ok(s);
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}
fn pp_programmes(pp:&str)->Vec<(String,String,String,String)>{
    // <programme channel="X" start="YYYYMMDDHHMMSS ..." stop="..."><title...>T</title>
    let mut out=Vec::new();
    let mut rest=pp;
    while let Some(i)=rest.find("<programme channel=\""){
        rest=&rest[i+20..];
        let Some(e)=rest.find('"') else{break};
        let ch=rest[..e].to_string(); rest=&rest[e..];
        let grab=|s:&str,key:&str|->Option<String>{
            let i=s.find(key)?; let s=&s[i+key.len()..];
            let digits:String=s.chars().take_while(|c|c.is_ascii_digit()).collect();
            if digits.len()>=14{Some(digits[..14].into())}else{None}
        };
        let (Some(st),Some(et))=(grab(rest,"start=\""),grab(rest,"stop=\"")) else{continue};
        let Some(ti)=rest.find("<title") else{continue};
        let after=&rest[ti..];
        let Some(gt)=after.find('>') else{continue};
        let Some(te)=after.find("</title>") else{continue};
        let title=after[gt+1..te].to_string();
        if !title.is_empty(){ out.push((ch,st,et,title)); }
        rest=&after[te..];
    } out
}
fn detect_operator(cfg:&Cfg)->String{
    const PREFIXES:[(&str,&[&str]);3]=[
        ("unicom",&["210.13.","61.135.","221.176.","123.112.","123.113.","123.114.","123.115.","123.116.","123.117.","123.118.","123.119.","123.120.","123.121.","123.122.","123.123.","123.124.","123.125.","123.126.","123.127."]),
        ("telecom",&["61.139.","222.64.","222.65.","222.66.","222.67.","218.16.","218.17.","218.18.","218.19.","218.20."]),
        ("mobile",&["211.136.","221.130.","183.192.","183.193.","183.194."]),
    ];
    for key in ["AUTH_SRV","EPG_SRV","UIOS_SRV"]{
        let host=parse_url(&cfg.get(key).cloned().unwrap_or_default().replace("https://","http://")).map(|u|u.host).unwrap_or_default();
        for (name,prefixes) in PREFIXES{
            if prefixes.iter().any(|p|host.starts_with(p)){return name.into();}
        }
    } String::new()
}

// ---- HTTP server ----
fn admin_cookie_value(user:&str,pass:&str,expiry:u64)->String{
    let mut mac=<Hmac<Sha256> as hmac::Mac>::new_from_slice(format!("{}:{}",user,pass).as_bytes()).unwrap();
    mac.update(expiry.to_string().as_bytes());
    let sig=mac.finalize().into_bytes();
    format!("{}.{}",expiry,sig.iter().map(|b|format!("{:02x}",b)).collect::<String>())
}
fn admin_cookie_ok(user:&str,pass:&str,value:&str)->bool{
    if pass.is_empty()||value.is_empty(){return false;}
    let Some((exp,_))=value.split_once('.') else{return false};
    let Ok(expiry)=exp.parse::<u64>() else{return false};
    if expiry<now_s(){return false;}
    value==admin_cookie_value(user,pass,expiry)
}
fn ct_eq(a:&str,b:&str)->bool{
    if a.len()!=b.len(){return false;}
    a.bytes().zip(b.bytes()).fold(0u8,|acc,(x,y)|acc|(x^y))==0
}
struct Req{ method:String,path:String,query:HashMap<String,String>,headers:HashMap<String,String>,body:Vec<u8>,client:String }
impl Req{
    fn host(&self)->String{ self.headers.get("host").cloned().unwrap_or_else(||"127.0.0.1".into()).split(':').next().unwrap_or("127.0.0.1").into() }
    fn is_lan(&self)->bool{ is_private(&self.client) }
}
fn send(stream:&mut TcpStream,code:u32,body:&[u8],ctype:&str,extra:&[(&str,&str)],cors:&str){
    let reason=match code{200=>"OK",204=>"No Content",302=>"Found",400=>"Bad Request",401=>"Unauthorized",403=>"Forbidden",404=>"Not Found",409=>"Conflict",502=>"Bad Gateway",503=>"Service Unavailable",_=>"OK"};
    let mut h=format!("HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",code,reason,ctype,body.len());
    if !cors.is_empty(){ h.push_str(&format!("Access-Control-Allow-Origin: {}\r\nVary: Origin\r\n",cors)); }
    for (k,v) in extra{ h.push_str(&format!("{}: {}\r\n",k,v)); }
    h.push_str("\r\n");
    let _=stream.write_all(h.as_bytes());
    let _=stream.write_all(body);
}
fn send_text(s:&mut TcpStream,code:u32,body:&str,cors:&str){ send(s,code,body.as_bytes(),"text/plain; charset=utf-8",&[],cors); }
fn send_json(s:&mut TcpStream,code:u32,v:&Value,cors:&str){ send(s,code,v.to_string().as_bytes(),"application/json; charset=utf-8",&[],cors); }

// --- gzip + ETag for the two big text resources (playlist / EPG) ---
// EPG is ~8MB of XML and the playlist ~56KB; both compress ~13x/9x.
// Clients that send Accept-Encoding: gzip get the compressed body,
// everyone else gets the identity body unchanged. A weak ETag over
// the identity body covers both encodings (If-None-Match uses weak
// comparison), so a revalidation hit answers 304 with no body.
// Compressed bodies are cached by ETag (max 4 entries) so the 8MB
// EPG is compressed once per content change, not once per request.
fn accepts_gzip(req:&Req)->bool{
    let Some(ae)=req.headers.get("accept-encoding") else{return false};
    let mut star=false;
    for part in ae.split(','){
        let mut it=part.split(';');
        let name=it.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut q=1.0f32;
        for p in it{ let p=p.trim(); if let Some(v)=p.strip_prefix("q="){ q=v.parse().unwrap_or(1.0); } }
        if name=="gzip"{ return q>0.0; }
        if name=="*"{ star=q>0.0; }
    }
    star
}
fn body_etag(body:&[u8])->String{
    use sha2::Digest as _;
    let digest=Sha256::digest(body);
    let hex:Vec<String>=digest[..16].iter().map(|b|format!("{:02x}",b)).collect();
    format!("W/\"{}-{}\"",hex.join(""),body.len())
}
fn etag_matches(if_none_match:&str,etag:&str)->bool{
    let bare=etag.strip_prefix("W/").unwrap_or(etag);
    if_none_match.split(',').any(|c|{
        let c=c.trim();
        c=="*"||c.strip_prefix("W/").unwrap_or(c)==bare
    })
}
static GZIP_CACHE: Mutex<Vec<(String,Arc<Vec<u8>>)>> = Mutex::new(Vec::new());
fn gzip_cached(etag:&str,body:&[u8])->Option<Arc<Vec<u8>>>{
    if let Ok(mut g)=GZIP_CACHE.lock(){
        if let Some(i)=g.iter().position(|(e,_)|e==etag){
            let hit=g.remove(i); g.push(hit.clone()); return Some(hit.1);
        }
    }
    let mut enc=flate2::write::GzEncoder::new(Vec::new(),flate2::Compression::default());
    if enc.write_all(body).is_err(){ return None; }
    let gz=Arc::new(enc.finish().ok()?);
    if gz.len()>=body.len(){ return None; }
    if let Ok(mut g)=GZIP_CACHE.lock(){
        g.retain(|(e,_)|e!=etag);
        g.push((etag.to_string(),gz.clone()));
        while g.len()>4{ g.remove(0); }
    }
    Some(gz)
}
fn send_cached(req:&Req,stream:&mut TcpStream,body:&[u8],ctype:&str,cache_control:&str,cors:&str){
    let etag=body_etag(body);
    if let Some(inm)=req.headers.get("if-none-match"){
        if etag_matches(inm,&etag){
            let mut h=format!("HTTP/1.1 304 Not Modified\r\nETag: {}\r\nCache-Control: {}\r\nVary: Accept-Encoding\r\n",etag,cache_control);
            if !cors.is_empty(){ h.push_str(&format!("Access-Control-Allow-Origin: {}\r\n",cors)); }
            h.push_str("\r\n");
            let _=stream.write_all(h.as_bytes());
            return;
        }
    }
    if accepts_gzip(req){
        if let Some(gz)=gzip_cached(&etag,body){
            send(stream,200,&gz,ctype,&[("Content-Encoding","gzip"),("ETag",&etag),
                ("Cache-Control",cache_control),("Vary","Accept-Encoding")],cors);
            return;
        }
    }
    send(stream,200,body,ctype,&[("ETag",&etag),("Cache-Control",cache_control),
        ("Vary","Accept-Encoding")],cors);
}

fn handle(gw:&Arc<Gateway>,mut stream:TcpStream,client:String){
    ACTIVE_REQUESTS.fetch_add(1,Ordering::SeqCst);
    let _req_guard=scopeguard(||{ ACTIVE_REQUESTS.fetch_sub(1,Ordering::SeqCst); });
    let _=stream.set_read_timeout(Some(Duration::from_secs(60)));
    let mut reader=BufReader::new(stream.try_clone().unwrap());
    let mut first=String::new();
    if reader.read_line(&mut first).is_err()||first.is_empty(){return;}
    let parts:Vec<&str>=first.trim().split_whitespace().collect();
    if parts.len()<2{return;}
    let method=parts[0].to_string(); let target=parts[1].to_string();
    let mut headers:HashMap<String,String>=HashMap::new();
    loop{
        let mut line=String::new();
        if reader.read_line(&mut line).is_err(){return;}
        let line=line.trim_end();
        if line.is_empty(){break;}
        if let Some((k,v))=line.split_once(':'){ headers.insert(k.trim().to_lowercase(),v.trim().into()); }
    }
    let len:usize=headers.get("content-length").and_then(|v|v.parse::<usize>().ok()).unwrap_or(0);
    let mut body=vec![0u8;len];
    if len>0{ let _=reader.read_exact(&mut body); }
    let (raw_path,raw_q)=match target.split_once('?'){Some((p,q))=>(p.to_string(),q.to_string()),None=>(target.clone(),String::new())};
    let mut query=HashMap::new();
    for pair in raw_q.split('&'){ if let Some((k,v))=pair.split_once('='){ query.insert(pct_decode(k),pct_decode(v)); } }
    let req=Req{method,path:raw_path,query,headers,body,client};
    // Long-lived streams run on dedicated threads so the worker pool
    // (WORKERS) only handles short requests and never starves admin/API.
    let bare=req.path.strip_prefix("/t/").and_then(|r|r.find('/').map(|i|&r[i..])).unwrap_or(&req.path);
    if ["/play/","/udp/","/rtp/"].iter().any(|p|bare.starts_with(p))||bare=="/tv"||bare=="/live"||bare=="/unicast.m3u"{
        let gw=gw.clone();
        std::thread::spawn(move||{ let mut s=stream; route(&gw,&req,&mut s); });
    }else{
        route(gw,&req,&mut stream);
    }
}
fn route(gw:&Arc<Gateway>,req:&Req,stream:&mut TcpStream){
    let cfg=gw.cfg();
    let cors={
        let origin=req.headers.get("origin").cloned().unwrap_or_default();
        let host=parse_url(&origin.replace("https://","http://")).map(|u|u.host).unwrap_or_default();
        if !host.is_empty()&&host==req.host(){origin}else{String::new()}
    };
    if req.method=="OPTIONS"{
        let extra:Vec<(&str,&str)>=if cors.is_empty(){vec![]}else{vec![("Access-Control-Allow-Methods","GET, POST, OPTIONS"),("Access-Control-Allow-Headers","Content-Type")]};
        send(stream,204,b"","text/plain",&extra,&cors); return;
    }
    let token_cfg=cfg.get("TOKEN").cloned().unwrap_or_default();
    // split token path
    let (path,path_token_ok,path_token_present)={
        if let Some(rest)=req.path.strip_prefix("/t/"){
            let (given,rest2)=match rest.find('/'){Some(i)=>(&rest[..i],&rest[i..]),None=>(rest,"/")};
            let ok=!token_cfg.is_empty()&&ct_eq(&pct_decode(given),&token_cfg);
            (rest2.to_string(),ok,true)
        }else{(req.path.clone(),false,false)}
    };
    let admin_authorized=|cfg:&Cfg|->bool{
        if req.is_lan(){return true;}
        let cookie=req.headers.get("cookie").cloned().unwrap_or_default();
        for part in cookie.split(';'){
            if let Some((n,v))=part.trim().split_once('='){
                if n=="iptv_admin"{
                    return admin_cookie_ok(cfg.get("ADMIN_USER").filter(|s|!s.is_empty()).map(|s|s.as_str()).unwrap_or("admin"),
                        cfg.get("ADMIN_PASS").map(|s|s.as_str()).unwrap_or(""),v);
                }
            }
        } false
    };
    let stream_authorized=|cfg:&Cfg|->bool{
        if req.is_lan()&&cfg.get("LAN_EXEMPT").map(|s|s=="1").unwrap_or(false){return true;}
        if path_token_ok{return true;}
        let t=cfg.get("TOKEN").cloned().unwrap_or_default();
        !t.is_empty()&&ct_eq(req.query.get("token").map(|s|s.as_str()).unwrap_or(""),&t)
    };
    if req.method=="POST"{
        return route_post(gw,req,stream,&cfg,&cors,admin_authorized(&cfg));
    }
    if path_token_present&&!path_token_ok{ return send_text(stream,403,"forbidden: token required",&cors); }
    match path.as_str(){
        "/"|"/admin"=>{
            if path_token_present{ return send_text(stream,403,"token path is for streams only",&cors); }
            if cfg.get("ADMIN_PASS").map(|s|s.is_empty()).unwrap_or(true){
                if req.is_lan(){ return send(stream,200,include_bytes!("../assets/setup_html.html"),"text/html; charset=utf-8",&[],&cors); }
                return send_text(stream,403,"admin account not set up yet; open this page from LAN first",&cors);
            }
            if !admin_authorized(&cfg){
                return send(stream,200,include_bytes!("../assets/login_html.html"),"text/html; charset=utf-8",&[],&cors);
            }
            send(stream,200,include_bytes!("../assets/admin_html.html"),"text/html; charset=utf-8",&[],&cors)
        }
        "/operator-name.png"=>{
            let body:Option<&[u8]>=match detect_operator(&cfg).as_str(){
                "unicom"=>Some(include_bytes!("../assets/name-unicom.png")),
                "telecom"=>Some(include_bytes!("../assets/name-telecom.png")),
                "mobile"=>Some(include_bytes!("../assets/name-mobile.png")), _=>None};
            match body{ Some(b)=>send(stream,200,b,"image/png",&[],&cors), None=>send_text(stream,404,"operator unknown",&cors) }
        }
        "/operator-logo.png"=>{
            let logo:Option<(&[u8],&str)>=match detect_operator(&cfg).as_str(){
                "unicom"=>Some((include_bytes!("../assets/logo-unicom.png"),"image/png")),
                "telecom"=>Some((include_bytes!("../assets/logo-telecom.svg"),"image/svg+xml")),
                "mobile"=>Some((include_bytes!("../assets/logo-mobile.svg"),"image/svg+xml")), _=>None};
            match logo{ Some((b,ct))=>send(stream,200,b,ct,&[],&cors), None=>send_text(stream,404,"operator unknown",&cors) }
        }
        "/health"=>{
            if !stream_authorized(&cfg){ return send_text(stream,403,"forbidden",&cors); }
            let st=gw.status();
            send_json(stream,200,&json!({"ok":true,"version":VERSION,"enabled":st["enabled"],"channels":st["channels"],"logged_in":st["logged_in"]}),&cors)
        }
        _ if path.starts_with("/api/")=>{
            if path_token_present{ return send_text(stream,403,"token path is for streams only",&cors); }
            if !admin_authorized(&cfg){ return send_text(stream,401,"login required",&cors); }
            match path.as_str(){
                _ if path.starts_with("/api/device-icon/")=>{
                    match device_icon_path(&path["/api/device-icon/".len()..])
                        .and_then(|p|std::fs::read(&p).ok().map(|b|(p,b))){
                        Some((p,b))=>{
                            let ct=match p.extension().and_then(|e|e.to_str()).unwrap_or(""){
                                "png"=>"image/png","jpg"|"jpeg"=>"image/jpeg",_=>"image/webp"};
                            send(stream,200,&b,ct,&[("Cache-Control","private, max-age=86400")],&cors);
                        }
                        None=>send_text(stream,404,"no icon",&cors),
                    }
                }
                "/api/status"=>send_json(stream,200,&gw.status(),&cors),
                "/api/backup"=>send_json(stream,200,&gw.backup_status(),&cors),
                "/api/relay_status"=>send_json(stream,200,&gw.relay_status(),&cors),
                "/api/channels"=>send_json(stream,200,&Value::Array(gw.channels(false).iter().map(|c|c.to_json()).collect()),&cors),
                "/api/logs"=>{ let rows=LOGS.lock().unwrap().clone(); let tail=&rows[rows.len().saturating_sub(500)..];
                    send_json(stream,200,&json!(tail),&cors) }
                "/api/logs/export"=>{ // all retained (7-day) log files, oldest first
                    let mut out=String::new();
                    if let Ok(g)=LOG_DIR.lock(){ if let Some(dir)=g.as_ref(){
                        let mut names:Vec<String>=std::fs::read_dir(dir).map(|rd|rd.flatten()
                            .map(|e|e.file_name().to_string_lossy().into_owned())
                            .filter(|n|log_file_day(n).is_some()).collect()).unwrap_or_default();
                        names.sort();
                        for n in &names{ if let Ok(s)=std::fs::read_to_string(format!("{}/{}",dir,n)){ out.push_str(&s); } }
                    } }
                    if out.is_empty(){ out=LOGS.lock().unwrap().join("\n"); }
                    send(stream,200,out.as_bytes(),"text/plain; charset=utf-8",
                        &[("Content-Disposition","attachment; filename=\"iptv-gateway-logs.txt\"")],&cors) }
                "/api/probe_all"=>{
                    let since=req.query.get("since").and_then(|v|v.parse().ok()).unwrap_or(0);
                    let gen=req.query.get("gen").and_then(|v|v.parse().ok()).unwrap_or(0);
                    send_json(stream,200,&gw.probe_status(since,gen),&cors) }
                "/api/poll"=>{
                    // One merged poll for the admin page: relay status
                    // + incremental probe results + subscription
                    // config, instead of three separate timers.
                    let since=req.query.get("since").and_then(|v|v.parse().ok()).unwrap_or(0);
                    let gen=req.query.get("gen").and_then(|v|v.parse().ok()).unwrap_or(0);
                    send_json(stream,200,&json!({
                        "relay":gw.relay_status(),
                        "probe":gw.probe_status(since,gen),
                        "config":{"PORT":cfg_int(&cfg,"PORT",7090),
                            "TOKEN":cfg.get("TOKEN").cloned().unwrap_or_default(),
                            "TOKEN_MODE":cfg.get("TOKEN_MODE").cloned().unwrap_or_else(||"content".into())},
                    }),&cors) }
                "/api/config"=>{
                    let mut out=serde_json::Map::new();
                    for (k,_) in defaults(){ out.insert(k.into(),json!(cfg.get(k).cloned().unwrap_or_default())); }
                    out.insert("PASS".into(),json!(""));
                    out.insert("pass_set".into(),json!(cfg.get("PASS").map(|s|!s.is_empty()).unwrap_or(false)));
                    out.insert("ADMIN_PASS".into(),json!(""));
                    out.insert("admin_pass_set".into(),json!(cfg.get("ADMIN_PASS").map(|s|!s.is_empty()).unwrap_or(false)));
                    out.insert("_interfaces".into(),json!(list_ifaces()));
                    send_json(stream,200,&Value::Object(out),&cors)
                }
                _=>send_text(stream,404,"not found",&cors),
            }
        }
        _ if ["/playlist.m3u","/multicast.m3u","/unicast.m3u","/multicast.json","/multicast.csv","/epg.xml","/tv","/live"].contains(&path.as_str())
            || path.starts_with("/udp/")||path.starts_with("/rtp/")||path.starts_with("/play/")||path.starts_with("/logo/")=>{
            if !gw.enabled(){ return send_text(stream,503,"iptv-gateway is disabled",&cors); }
            if !stream_authorized(&cfg){ return send_text(stream,403,"forbidden: token required",&cors); }
            stream_get(gw,req,stream,&cfg,&path,path_token_ok,&cors)
        }
        _=>send_text(stream,404,"not found",&cors),
    }
}

fn stream_get(gw:&Arc<Gateway>,req:&Req,stream:&mut TcpStream,cfg:&Cfg,path:&str,path_token_ok:bool,cors:&str){
    let host=req.host();
    let token=if req.is_lan()&&cfg.get("LAN_EXEMPT").map(|s|s=="1").unwrap_or(false)
        &&!req.query.contains_key("token")&&!path_token_ok{String::new()}
        else{cfg.get("TOKEN").cloned().unwrap_or_default()};
    match path{
        "/playlist.m3u"=>{
            let sym=req.query.get("symbolic").map(|v|v=="1");
            // private: a token-fetched playlist embeds the token in
            // every channel URL, shared caches must never store it
            send_cached(req,stream,gw.playlist(&host,&token,sym).as_bytes(),
                "audio/x-mpegurl; charset=utf-8","private, max-age=300",cors)
        }
        "/multicast.m3u"=>send(stream,200,gw.multicast_m3u(&host,&token).as_bytes(),"audio/x-mpegurl; charset=utf-8",&[],cors),
        "/unicast.m3u"=>{
            // 直播源订阅: signed RTSP URLs, regenerated per refresh
            // (120s cache inside); ?download=1 exports the file.
            // private/no-cache: signed URLs are account-bound.
            let body=match gw.unicast_m3u(&host,&token){
                Ok(b)=>b, Err(e)=>return send_text(stream,502,&e,cors) };
            if req.query.get("download").map(|v|v=="1").unwrap_or(false){
                send(stream,200,body.as_bytes(),"audio/x-mpegurl; charset=utf-8",
                    &[("Content-Disposition","attachment; filename=\"iptv-gateway-unicast.m3u\""),
                      ("Cache-Control","private, no-cache")],cors)
            }else{
                send(stream,200,body.as_bytes(),"audio/x-mpegurl; charset=utf-8",
                    &[("Cache-Control","private, no-cache")],cors)
            }
        }
        "/multicast.json"=>{
            let rows:Vec<Value>=gw.channels(false).iter().filter(|c|!c.multicast.is_empty()).map(|c|json!({
                "number":c.number,"name":c.name,"group":c.group,"channel_id":c.id,"multicast":c.multicast,
                "udp_url":format!("udp://@{}",c.multicast),"timeshift":c.timeshift})).collect();
            send_json(stream,200,&Value::Array(rows),cors)
        }
        "/multicast.csv"=>send(stream,200,gw.multicast_csv().as_bytes(),"text/csv; charset=utf-8",&[],cors),
        // EPG refreshes every 6h upstream; 1h cache + ETag revalidation
        "/epg.xml"=>send_cached(req,stream,gw.epg_xml().as_bytes(),
            "application/xml; charset=utf-8","public, max-age=3600",cors),
        "/live"=>{
            let ch=req.query.get("ch").cloned().unwrap_or_default();
            match gw.pick_live(&ch){
                None=>send_text(stream,404,"unknown channel",cors),
                Some(picked)=>{
                    if cfg.get("LIVE_MODE").map(|s|s=="rtp2httpd").unwrap_or(false)&&!picked.multicast.is_empty(){
                        let url=format!("http://{}:{}/udp/{}",host,cfg_int(cfg,"RTP2HTTPD_PORT",5140),picked.multicast);
                        send(stream,302,b"","text/plain",&[("Location",&url)],cors);
                    }else if let Some((a,p))=parse_multicast(&picked.multicast){
                        relay_multicast(gw,stream,&a,p,cors,&req.client,&service_label(&picked.name,&picked.multicast));
                    }else if is_http_url(&picked.url){
                        relay_http_backup(gw,stream,&picked,cors,&req.client);
                    }else{ send_text(stream,400,"bad multicast address",cors); }
                }
            }
        }
        "/tv"=>relay_catchup(gw,req,stream,cfg,&host,cors),
        _ if path.starts_with("/udp/")||path.starts_with("/rtp/")=>{
            match parse_multicast(path){ Some((a,p))=>{
                let mc=format!("{}:{}",a,p);
                let name=gw.channels(false).into_iter().find(|c|c.multicast==mc).map(|c|c.name).unwrap_or_default();
                relay_multicast(gw,stream,&a,p,cors,&req.client,&service_label(&name,&mc))},
                None=>send_text(stream,400,"bad multicast address",cors) }
        }
        _ if path.starts_with("/logo/")=>serve_logo(gw,stream,cfg,path,cors),
        _ if path.starts_with("/play/")=>{
            let key=pct_decode(&path[6..]);
            relay_play(gw,stream,&key,cors,&req.client)
        }
        _=>send_text(stream,404,"not found",cors),
    }
}
fn stream_headers(stream:&mut TcpStream){
    tune_stream_socket(stream);
    let _=stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: video/MP2T\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n");
}
// Relay multicast packets to one HTTP client, coalescing the 1316-byte TS
// packets into ~64KB writes like rtp2httpd (measured: ~64KB every ~58ms
// at 9Mbps; at most 70ms of added latency). Per-packet
// writes mean ~850 small TCP segments/s at 9Mbps, which Wi-Fi aggregation
// and Nagle/delayed-ACK turn into clustered, bursty delivery.
// Returns Ok(true) when the source stalled (caller may fail over),
// Ok(false) when the channel closed, Err on client write failure.
fn relay_ring(cursor:&mut Cursor,stream:&mut TcpStream,zc:bool,stall:Duration,stat:&Arc<ClientStat>)->std::io::Result<bool>{
    cursor.stat=Some(stat.clone());
    loop{
        if stat.kill.load(Ordering::SeqCst){
            log(&format!("client {} disconnected by admin ({})",stat.client,stat.service.lock().map(|v|v.clone()).unwrap_or_default()));
            return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe,"disconnected by admin"));
        }
        match cursor.next_batch(stall,zc){
            Ok(Some(Batch::Copy(batch)))=>{
                RELAY_BATCHES.fetch_add(1,Ordering::Relaxed);
                let n=batch.len() as u64;
                stat_send(stat,n,stream.write_all(&batch))?;
            }
            Ok(Some(Batch::File{fd,segs}))=>{
                RELAY_BATCHES.fetch_add(1,Ordering::Relaxed);
                for (off,n) in segs{ stat_send(stat,n as u64,sendfile_all(stream,fd,off,n))?; }
            }
            Ok(None)=>return Ok(true),
            Err(())=>return Ok(false),
        }
    }
}
fn relay_multicast(gw:&Arc<Gateway>,stream:&mut TcpStream,addr:&str,port:u16,cors:&str,client:&str,service:&str){
    let cfg=gw.cfg();
    let Some(_guard)=acquire_stream(&cfg) else{
        log_warn("max clients reached, rejecting stream");
        return send_text(stream,503,"max clients reached",cors); };
    let zc=cfg_zerocopy(&cfg);
    let (stat,_client_guard)=register_client(client,service,"组播连接中");
    match gw.hub.subscribe(addr,port){
        Err(e)=>send_text(stream,502,&format!("error: {}",e),cors),
        Ok(mut cursor)=>{
            if !cursor.wait_first(Duration::from_secs(8)){
                send_text(stream,502,&format!("no multicast packets from {}:{} (check upstream interface / IGMP)",addr,port),cors)
            }else{
                *stat.state.lock().unwrap()="组播传输中".into();
                stream_headers(stream);
                let _=relay_ring(&mut cursor,stream,zc,Duration::from_secs(20),&stat);
            }
        }
    }
}
fn relay_play(gw:&Arc<Gateway>,stream:&mut TcpStream,key:&str,cors:&str,client:&str){
    let mut cands=None;
    for (primary,cs) in merge_channels(&gw.channels(false)){
        if key==channel_key(&primary)||cs.iter().any(|c|key==channel_key(c)){ cands=Some(cs); break; }
    }
    let Some(mut cands)=cands else{ return send_text(stream,404,"unknown channel",cors); };
    let primary_count=cands.len();
    cands.extend(backup_for(&cands,&gw.backup.lock().unwrap()));
    let service=service_label(&cands[0].name,&cands[0].multicast);
    let cfg=gw.cfg();
    let Some(_guard)=acquire_stream(&cfg) else{
        log_warn("max clients reached, rejecting stream");
        return send_text(stream,503,"max clients reached",cors); };
    let zc=cfg_zerocopy(&cfg);
    let (stat,_client_guard)=register_client(client,&service,"组播连接中");
    let mut sent=false;
    for idx in 0..=cands.len(){
        if idx==primary_count{
            // Operator unicast backup: signed RTSP live URL from
            // login (getPlayURL4UIOS, no playseek = live edge).
            // Tried after every primary multicast line, before
            // user backup lines; primary recovery wins next play.
            if let Some(uc)=cands[..primary_count].iter().find(|c|c.timeshift&&!c.id.is_empty()).cloned(){
                match relay_unicast_line(gw,&uc,stream,&mut sent,&stat){
                    Ok(true)=>{ log(&format!("play failover: {} unicast stalled/ended, next line",uc.name)); }
                    Ok(false)=>{ log(&format!("play failover: {} unicast no data, next line",uc.name)); }
                    Err(_)=>return,
                }
            }
            if idx==cands.len(){break;}
        }
        let c=&cands[idx];
        let tier=if idx<primary_count{"主源"}else{"备用源"};
        if c.multicast.is_empty()&&is_http_url(&c.url){
            // http live backup (HLS/direct TS): gateway pulls and
            // relays it; only reached after higher lines had no data.
            *stat.service.lock().unwrap()=format!("{}\n{}",c.name,c.url);
            log(&format!("play {}: {} {}",tier,c.name,c.url));
            match relay_http_line(c,stream,&mut sent,&stat){
                Ok(true)=>{ log(&format!("play failover: {} http backup stalled/ended, next line",c.name)); }
                Ok(false)=>{ log(&format!("play failover: {} http backup no data, next line",c.name)); }
                Err(_)=>return,
            }
            continue;
        }
        let Some((a,p))=parse_multicast(&c.multicast) else{continue};
        let Ok(mut cursor)=gw.hub.subscribe(&a,p) else{continue};
        // No-data budget: rtp2httpd's HTTP proxy gives up after
        // ~3s waiting for upstream headers, so primary lines must
        // fail over to unicast within that window (measured:
        // gateway TTFB was 4.1s, rtp2httpd 503 at 3.0s). Normal
        // multicast TTFB measured 0.005-0.07s; split a 1.5s
        // budget across primary lines, leaving margin for the
        // signed-URL fetch. Backup lines keep 4s.
        let wait=if idx<primary_count{
            Duration::from_secs_f64((1.5/primary_count as f64).max(0.6))
        }else{Duration::from_secs(4)};
        if !cursor.wait_first(wait){
            gw.live_probe.lock().unwrap().insert(c.multicast.clone(),(Instant::now(),false));
            log(&format!("play failover: {} {} {} no data, next line",tier,c.name,c.multicast)); continue;
        }
        {
            if !sent{ stream_headers(stream); sent=true; }
            *stat.state.lock().unwrap()="组播传输中".into();
            *stat.service.lock().unwrap()=service_label(&c.name,&c.multicast);
            gw.live_probe.lock().unwrap().insert(c.multicast.clone(),(Instant::now(),true));
            log(&format!("play {}: {} {}",tier,c.name,c.multicast));
            match relay_ring(&mut cursor,stream,zc,Duration::from_secs(8),&stat){
                    Ok(true)=>{ log(&format!("play failover: {} stalled, next line",c.name)); }
                    Ok(false)=>{ log(&format!("play failover: {} source closed, next line",c.name)); }
                Err(_)=>return,
            }
        }
    }
    if !sent{ send_text(stream,502,"no line carries data",cors); }
}
// Relay operator unicast live (signed RTSP, no playseek).
// Ok(true)=flowed then ended/stalled, Ok(false)=no data.
fn relay_unicast_line(gw:&Arc<Gateway>,c:&Channel,stream:&mut TcpStream,sent:&mut bool,
                      stat:&Arc<ClientStat>)->std::io::Result<bool>{
    let cfg=gw.cfg();
    let url=match gw.operator.signed_url(&c.id){ Ok(u)=>u, Err(e)=>{
        log(&format!("unicast signed url failed {}: {}",c.name,e)); return Ok(false); } };
    let mut rtsp=match Rtsp::open(&url,&cfg_iface(&cfg,"RTSP_IFACE")){
        Ok(r)=>r, Err(e)=>{ log(&format!("unicast rtsp open failed {}: {}",c.name,e)); return Ok(false); } };
    let mut batch:Vec<u8>=Vec::with_capacity(65536);
    if !rtsp.next_batch(&mut batch){ rtsp.close(); return Ok(false); }
    if !*sent{ stream_headers(stream); *sent=true; }
    *stat.state.lock().unwrap()="单播传输中".into();
    *stat.service.lock().unwrap()=format!("{}\n单播 RTSP",c.name);
    log(&format!("play 单播备用: {} (multicast {} no data)",c.name,c.multicast));
    loop{
        if stat.kill.load(Ordering::SeqCst){ rtsp.close();
            return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe,"disconnected by admin")); }
        RELAY_BATCHES.fetch_add(1,Ordering::Relaxed);
        let q=batch.len() as u64;
        stat.queue.store(q,Ordering::Relaxed);
        stat.queue_cap.store(65536,Ordering::Relaxed);
        stat.queue_peak.fetch_max(q,Ordering::Relaxed);
        if stat_send(stat,q,write_chunk(stream,&batch)).is_err(){ rtsp.close();
            return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe,"client gone")); }
        if !rtsp.next_batch(&mut batch){break;}
    }
    rtsp.close(); Ok(true)
}
// ---- http backup source relay ----
// Backup lines that are plain http(s) live URLs (HLS .m3u8 or a
// direct TS stream) are pulled by the gateway and relayed to the
// player as one continuous TS stream, same /play/ entry as
// multicast. Only reached when every primary (and higher-ranked
// backup) line carried no data, so primary recovery wins on the
// next play. A reader thread feeds chunks through a bounded
// channel: first-data and stall timeouts stay enforceable even
// though the upstream read itself blocks, and dropping the
// receiver (client gone / failover) stops the pull.
fn http_backup_agent()->ureq::Agent{
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(8))
        .timeout_read(Duration::from_secs(15))
        .build()
}
fn http_backup_get(agent:&ureq::Agent,url:&str,headers:&str)->Result<ureq::Response,String>{
    let mut req=agent.get(url)
        .set("User-Agent","iptv-gateway backup-source")
        .set("Accept","*/*");
    for line in headers.lines(){
        if let Some((k,v))=line.split_once(':'){
            let (k,v)=(k.trim(),v.trim());
            if !k.is_empty()&&!v.is_empty(){ req=req.set(k,v); }
        }
    }
    req.call().map_err(|e|e.to_string())
}
// Resolve a possibly-relative HLS URI against the playlist URL.
fn resolve_url(base:&str,rel:&str)->String{
    let rel=rel.trim();
    if is_http_url(rel){ return rel.to_string(); }
    let Some(scheme_end)=base.find("://") else{ return rel.to_string() };
    let after=&base[scheme_end+3..];
    let authority=after.split('/').next().unwrap_or("");
    let origin=&base[..scheme_end+3+authority.len()];
    if let Some(r)=rel.strip_prefix("//"){
        return format!("{}://{}", &base[..scheme_end], r);
    }
    if rel.starts_with('/'){ return format!("{}{}",origin,rel); }
    let path=base.split(['?','#']).next().unwrap_or(base);
    match path.rfind('/'){
        Some(i)=>format!("{}/{}", &path[..i], rel),
        None=>format!("{}/{}", origin, rel),
    }
}
struct HlsPlaylist{
    variant:Option<String>,       // master playlist: best variant URL
    segments:Vec<(u64,String)>,   // (media sequence, segment URL)
    init:Option<String>,          // EXT-X-MAP init segment URL
    target:f64, endlist:bool, encrypted:bool,
}
fn parse_hls(text:&str,base:&str)->HlsPlaylist{
    let mut out=HlsPlaylist{variant:None,segments:Vec::new(),init:None,
        target:6.0,endlist:false,encrypted:false};
    let mut seq:u64=0;
    let mut best_bw:u64=0;
    let mut pending_bw:Option<u64>=None;
    for ln in text.lines().map(|l|l.trim()){
        if let Some(v)=ln.strip_prefix("#EXT-X-TARGETDURATION:"){
            out.target=v.trim().parse().unwrap_or(6.0);
        }else if let Some(v)=ln.strip_prefix("#EXT-X-MEDIA-SEQUENCE:"){
            seq=v.trim().parse().unwrap_or(0);
        }else if ln.starts_with("#EXT-X-ENDLIST"){
            out.endlist=true;
        }else if ln.starts_with("#EXT-X-KEY:"){
            if !ln.contains("METHOD=NONE"){ out.encrypted=true; }
        }else if ln.starts_with("#EXT-X-MAP:"){
            if let Some(i)=ln.find("URI=\""){
                let uri=ln[i+5..].split('"').next().unwrap_or("");
                if !uri.is_empty(){ out.init=Some(resolve_url(base,uri)); }
            }
        }else if ln.starts_with("#EXT-X-STREAM-INF:"){
            pending_bw=Some(ln.split("BANDWIDTH=").nth(1)
                .and_then(|v|v.split(|c:char|!c.is_ascii_digit()).next())
                .and_then(|v|v.parse().ok()).unwrap_or(0));
        }else if !ln.is_empty()&&!ln.starts_with('#'){
            if let Some(bw)=pending_bw.take(){
                if out.variant.is_none()||bw>best_bw{
                    best_bw=bw; out.variant=Some(resolve_url(base,ln));
                }
            }else{
                out.segments.push((seq,resolve_url(base,ln)));
                seq+=1;
            }
        }
    }
    out
}
// Reader thread body: sends stream chunks; Err string ends it.
fn http_backup_pump(url:String,headers:String,tx:mpsc::SyncSender<Result<Vec<u8>,String>>){
    let agent=http_backup_agent();
    let send=|tx:&mpsc::SyncSender<Result<Vec<u8>,String>>,b:Vec<u8>|->bool{
        b.is_empty()||tx.send(Ok(b)).is_ok()
    };
    // First fetch decides HLS vs direct stream by content, not by
    // URL suffix (many live URLs hide .m3u8 behind a path/query).
    let resp=match http_backup_get(&agent,&url,&headers){
        Ok(r)=>r, Err(e)=>{ let _=tx.send(Err(e)); return; }
    };
    let ctype=resp.content_type().to_lowercase();
    let mut reader=resp.into_reader();
    let mut head=vec![0u8;8192];
    let n=match reader.read(&mut head){
        Ok(n)=>n, Err(e)=>{ let _=tx.send(Err(e.to_string())); return; }
    };
    head.truncate(n);
    let head_text=String::from_utf8_lossy(&head);
    let is_hls=ctype.contains("mpegurl")||head_text.trim_start().starts_with("#EXTM3U");
    if !is_hls{
        // Direct stream (TS/FLV/...): pass bytes through as-is.
        if !send(&tx,head){ return; }
        let mut buf=vec![0u8;65536];
        loop{
            match reader.read(&mut buf){
                Ok(0)=>{ let _=tx.send(Err("http backup stream ended".into())); return; }
                Ok(n)=>{ if !send(&tx,buf[..n].to_vec()){ return; } }
                Err(e)=>{ let _=tx.send(Err(e.to_string())); return; }
            }
        }
    }
    // HLS: read the whole first playlist, follow master -> variant,
    // then poll the media playlist and relay new segments in order.
    let mut text=head_text.into_owned();
    let mut rest=Vec::new();
    if reader.take(2*1024*1024).read_to_end(&mut rest).is_err(){
        let _=tx.send(Err("hls playlist read failed".into())); return;
    }
    text.push_str(&String::from_utf8_lossy(&rest));
    let mut playlist_url=url.clone();
    let mut pl=parse_hls(&text,&playlist_url);
    if let Some(variant)=pl.variant.clone(){
        playlist_url=variant;
        match http_backup_get(&agent,&playlist_url,&headers)
            .and_then(|r|{ let mut t=String::new();
                r.into_reader().take(2*1024*1024).read_to_string(&mut t)
                    .map(|_|t).map_err(|e|e.to_string()) }){
            Ok(t)=>{ pl=parse_hls(&t,&playlist_url); }
            Err(e)=>{ let _=tx.send(Err(e)); return; }
        }
    }
    if pl.encrypted{
        let _=tx.send(Err("hls backup is encrypted (EXT-X-KEY), not supported".into()));
        return;
    }
    let mut next_seq:Option<u64>=None;
    let mut sent_init=false;
    let mut failures=0;
    loop{
        if !sent_init{
            if let Some(init)=&pl.init{
                match http_backup_get(&agent,init,&headers)
                    .and_then(|r|{ let mut b=Vec::new();
                        r.into_reader().take(16*1024*1024).read_to_end(&mut b)
                            .map(|_|b).map_err(|e|e.to_string()) }){
                    Ok(b)=>{ if !send(&tx,b){ return; } }
                    Err(e)=>{ let _=tx.send(Err(e)); return; }
                }
            }
            sent_init=true;
        }
        // Start near the live edge: last 3 segments of the first
        // playlist, then every newer sequence exactly once.
        let start=match next_seq{
            Some(s)=>s,
            None=>pl.segments.iter().map(|(s,_)|*s)
                .max().map(|m|m.saturating_sub(2)).unwrap_or(0),
        };
        let mut progressed=false;
        for (seq,seg) in &pl.segments{
            if *seq<start{ continue; }
            match http_backup_get(&agent,seg,&headers)
                .and_then(|r|{ let mut b=Vec::new();
                    r.into_reader().take(64*1024*1024).read_to_end(&mut b)
                        .map(|_|b).map_err(|e|e.to_string()) }){
                Ok(b) if !b.is_empty()=>{
                    if !send(&tx,b){ return; }
                    next_seq=Some(seq+1); progressed=true; failures=0;
                }
                _=>{ failures+=1; }
            }
        }
        if pl.endlist{
            let _=tx.send(Err("hls backup ended (ENDLIST)".into())); return;
        }
        if failures>10{
            let _=tx.send(Err("hls backup segments keep failing".into())); return;
        }
        // Poll at half the target duration (clamped), sooner after
        // progress so segment cadence is not the bottleneck.
        let wait=if progressed{ (pl.target/2.0).clamp(0.5,5.0) }else{ 1.0 };
        std::thread::sleep(Duration::from_secs_f64(wait));
        match http_backup_get(&agent,&playlist_url,&headers)
            .and_then(|r|{ let mut t=String::new();
                r.into_reader().take(2*1024*1024).read_to_string(&mut t)
                    .map(|_|t).map_err(|e|e.to_string()) }){
            Ok(t)=>{
                pl=parse_hls(&t,&playlist_url);
                if pl.encrypted{
                    let _=tx.send(Err("hls backup is encrypted (EXT-X-KEY), not supported".into()));
                    return;
                }
            }
            Err(_)=>{ failures+=1; }
        }
    }
}
// Relay one http backup line to the client. Returns Ok(true) when
// data flowed then stalled/ended (caller may fail over to the next
// line), Ok(false) when it never produced data, Err on client
// write failure (caller stops).
fn relay_http_line(c:&Channel,stream:&mut TcpStream,sent:&mut bool,
                   stat:&Arc<ClientStat>)->std::io::Result<bool>{
    let (tx,rx)=mpsc::sync_channel::<Result<Vec<u8>,String>>(64);
    let (url,headers)=(c.url.clone(),c.headers.clone());
    std::thread::spawn(move||http_backup_pump(url,headers,tx));
    let mut flowed=false;
    loop{
        if stat.kill.load(Ordering::SeqCst){
            return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe,"disconnected by admin"));
        }
        // First data within 10s, then no gap over 20s (HLS segment
        // cadence included) before failing over.
        let wait=if flowed{Duration::from_secs(20)}else{Duration::from_secs(10)};
        match rx.recv_timeout(wait){
            Ok(Ok(chunk))=>{
                if !*sent{ stream_headers(stream); *sent=true; }
                flowed=true;
                *stat.state.lock().unwrap()="备用源传输中".into();
                stat_send(stat,chunk.len() as u64,stream.write_all(&chunk))?;
            }
            Ok(Err(e))=>{
                log(&format!("http backup {} ended: {}",c.name,e));
                return Ok(flowed);
            }
            Err(mpsc::RecvTimeoutError::Timeout)=>{
                log(&format!("http backup {} {} no data, next line",c.name,c.url));
                return Ok(flowed);
            }
            Err(mpsc::RecvTimeoutError::Disconnected)=>return Ok(flowed),
        }
    }
}
fn relay_http_backup(gw:&Arc<Gateway>,stream:&mut TcpStream,c:&Channel,cors:&str,client:&str){
    let cfg=gw.cfg();
    let Some(_guard)=acquire_stream(&cfg) else{
        log_warn("max clients reached, rejecting stream");
        return send_text(stream,503,"max clients reached",cors); };
    let service=format!("{}\n{}",c.name,c.url);
    let (stat,_client_guard)=register_client(client,&service,"备用源连接中");
    log(&format!("play 备用源: {} {}",c.name,c.url));
    let mut sent=false;
    match relay_http_line(c,stream,&mut sent,&stat){
        Ok(_)=>{ if !sent{ send_text(stream,502,"http backup carries no data",cors); } }
        Err(_)=>{}
    }
}
fn relay_catchup(gw:&Arc<Gateway>,req:&Req,stream:&mut TcpStream,cfg:&Cfg,host:&str,cors:&str){
    let ch=req.query.get("ch").cloned().unwrap_or_default();
    if ch.is_empty(){ return send_text(stream,400,"missing ch",cors); }
    let begin=req.query.get("b").cloned().unwrap_or_default();
    let end=req.query.get("e").cloned().unwrap_or_default();
    let conv=|s:&str|->String{
        // YYYYMMDDHHMMSS UTC -> +8h
        if s.len()!=14{return s.into();}
        let (y,mo,d,h,mi,se)=(s[0..4].parse::<i64>().unwrap_or(0),s[4..6].parse::<i64>().unwrap_or(0),
            s[6..8].parse::<i64>().unwrap_or(0),s[8..10].parse::<i64>().unwrap_or(0),
            s[10..12].parse::<i64>().unwrap_or(0),s[12..14].parse::<i64>().unwrap_or(0));
        let mut tm:libc::tm=unsafe{std::mem::zeroed()};
        tm.tm_year=(y-1900) as i32; tm.tm_mon=(mo-1) as i32; tm.tm_mday=d as i32;
        tm.tm_hour=h as i32; tm.tm_min=mi as i32; tm.tm_sec=se as i32;
        let t=unsafe{libc::timegm(&mut tm)}+8*3600;
        let mut out:libc::tm=unsafe{std::mem::zeroed()};
        unsafe{libc::gmtime_r(&t,&mut out);}
        format!("{:04}{:02}{:02}{:02}{:02}{:02}",out.tm_year+1900,out.tm_mon+1,out.tm_mday,out.tm_hour,out.tm_min,out.tm_sec)
    };
    let mut url=match gw.operator.signed_url(&ch){ Ok(u)=>u, Err(e)=>return send_text(stream,502,&format!("error: {}",e),cors) };
    if !begin.is_empty()&&!end.is_empty(){ url.push_str(&format!("&playseek={}-{}",conv(&begin),conv(&end))); }
    let via_rtp=|stream:&mut TcpStream|{
        let rest=url.strip_prefix("rtsp://").unwrap_or(&url);
        let (authority,pathq)=match rest.find('/'){Some(i)=>(&rest[..i],&rest[i..]),None=>(rest,"/")};
        let hostname=authority.split(':').next().unwrap_or("");
        let (p,q)=match pathq.split_once('?'){Some((p,q))=>(p,q),None=>(pathq,"")};
        let proxy=format!("http://{}:{}/rtsp/{}{}?{}",host,cfg_int(cfg,"RTP2HTTPD_PORT",5140),hostname,p,q);
        send(stream,302,b"","text/plain",&[("Location",&proxy)],cors);
    };
    if cfg.get("CATCHUP_MODE").map(|s|s=="rtp2httpd").unwrap_or(false){ return via_rtp(stream); }
    let Some(_guard)=acquire_stream(cfg) else{
        log_warn("max clients reached, rejecting stream");
        return send_text(stream,503,"max clients reached",cors); };
    let service=gw.channels(false).into_iter().find(|c|c.id==ch)
        .map(|c|format!("回看 {}",c.name)).unwrap_or_else(||format!("回看 {}",ch));
    let (stat,_client_guard)=register_client(&req.client,&service,"RTSP 连接中");
    match Rtsp::open(&url,&cfg_iface(cfg,"RTSP_IFACE")){
        Err(e)=>{
            log(&format!("builtin rtsp relay failed: {}",e));
            if cfg.get("FALLBACK_RTP2HTTPD").map(|s|s=="1").unwrap_or(false){
                log("falling back to rtp2httpd for catchup"); via_rtp(stream);
            }else{ send_text(stream,502,&format!("rtsp relay failed: {}",e),cors); }
        }
        Ok(mut rtsp)=>{
            let mut batch:Vec<u8>=Vec::with_capacity(65536);
            if !rtsp.next_batch(&mut batch){
                rtsp.close();
                if cfg.get("FALLBACK_RTP2HTTPD").map(|s|s=="1").unwrap_or(false){ via_rtp(stream); }
                else{ send_text(stream,502,"rtsp relay failed: no data",cors); }
            }else{
                *stat.state.lock().unwrap()="RTSP 播放中".into();
                stream_headers(stream);
                loop{
                    if stat.kill.load(Ordering::SeqCst){break;}
                    RELAY_BATCHES.fetch_add(1,Ordering::Relaxed);
                    let q=batch.len() as u64;
                    stat.queue.store(q,Ordering::Relaxed);
                    stat.queue_cap.store(65536,Ordering::Relaxed);
                    stat.queue_peak.fetch_max(q,Ordering::Relaxed);
                    if stat_send(&stat,q,write_chunk(stream,&batch)).is_err(){break;}
                    if !rtsp.next_batch(&mut batch){break;}
                }
                rtsp.close();
            }
        }
    }
}
fn route_post(gw:&Arc<Gateway>,req:&Req,stream:&mut TcpStream,cfg:&Cfg,cors:&str,admin_ok:bool){
    let body:Value=serde_json::from_slice(&req.body).unwrap_or(json!({}));
    match req.path.as_str(){
        "/api/admin_setup"=>{
            if !req.is_lan(){ return send_text(stream,403,"setup from LAN only",cors); }
            if cfg.get("ADMIN_PASS").map(|s|!s.is_empty()).unwrap_or(false){
                return send_text(stream,409,"admin account already set up",cors);
            }
            let user=body["username"].as_str().unwrap_or("").trim().to_string();
            let pass=body["password"].as_str().unwrap_or("").to_string();
            if user.is_empty(){ return send_text(stream,400,"username required",cors); }
            if pass.len()<6{ return send_text(stream,400,"password too short (min 6)",cors); }
            let mut c=gw.cfg.lock().unwrap();
            c.insert("ADMIN_USER".into(),user); c.insert("ADMIN_PASS".into(),pass);
            save_config(&c);
            log(&format!("admin account set up from {}",req.client));
            send_json(stream,200,&json!({"ok":true}),cors)
        }
        "/api/admin_login"=>{
            let user=cfg.get("ADMIN_USER").filter(|s|!s.is_empty()).cloned().unwrap_or_else(||"admin".into());
            let pass=cfg.get("ADMIN_PASS").cloned().unwrap_or_default();
            let gu=body["username"].as_str().unwrap_or("");
            let gp=body["password"].as_str().unwrap_or("");
            if pass.is_empty()||!ct_eq(gu,&user)||!ct_eq(gp,&pass){
                log(&format!("admin login failed from {}",req.client));
                std::thread::sleep(Duration::from_secs(1));
                return send_json(stream,401,&json!({"error":"bad password"}),cors);
            }
            let value=admin_cookie_value(&user,&pass,now_s()+7*86400);
            let cookie=format!("iptv_admin={}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax",value,7*86400);
            send(stream,200,json!({"ok":true}).to_string().as_bytes(),"application/json",&[("Set-Cookie",&cookie)],cors);
            log(&format!("admin login ok from {}",req.client));
        }
        _=>{
            if !admin_ok{ return send_text(stream,401,"login required",cors); }
            match req.path.as_str(){
                "/api/config"=>{
                    let (restarting,token,token_mode,symbolic_play,port,enabled)={
                        let mut c=gw.cfg.lock().unwrap();
                        let before=c.clone();
                        for (k,_) in defaults(){
                            if let Some(v)=body.get(k){
                                if v.is_null(){continue;}
                                let mut value=match v{ Value::String(s)=>s.trim().to_string(), _=>v.to_string() };
                                // 保存保护：账号类字段留空保留原值（同密码逻辑），
                                // 防表单未载入时空表单覆盖已配置账号/令牌/接口/端口。
                                if value.is_empty()&&["PASS","ADMIN_PASS","USERID","STBID","MAC",
                                    "TOKEN","ADMIN_USER","UPSTREAM_IFACE","PORT","LISTEN"].contains(&k)
                                    &&c.get(k).map(|s|!s.is_empty()).unwrap_or(false){continue;}
                                if ["ENABLED","MERGE_CHANNELS","SYMBOLIC_PLAY","ZEROCOPY"].contains(&k){
                                    value=if ["1","true","yes","on"].contains(&value.to_lowercase().as_str()){"1".into()}else{"0".into()};
                                }
                                // clamp numeric relay tuning to sane ranges
                                let value=match k{
                                    "MAX_CLIENTS"=>value.parse::<i64>().map(|v|v.clamp(0,1000).to_string()).unwrap_or_else(|_|"10".into()),
                                    "WORKERS"=>value.parse::<i64>().map(|v|v.clamp(1,64).to_string()).unwrap_or_else(|_|"2".into()),
                                    "UDP_RCVBUF_SIZE"=>value.parse::<i64>().map(|v|v.clamp(65536,67108864).to_string()).unwrap_or_else(|_|"4194304".into()),
                                    "BUFFER_POOL_MAX_SIZE"=>value.parse::<i64>().map(|v|v.clamp(0,67108864).to_string()).unwrap_or_else(|_|"8388608".into()),
                                    "MCAST_REJOIN_INTERVAL"=>value.parse::<i64>().map(|v|v.clamp(0,86400).to_string()).unwrap_or_else(|_|"0".into()),
                                    "LOG_LEVEL"=>if ["error","warn","info","debug"].contains(&value.to_lowercase().as_str()){value.to_lowercase()}else{"info".into()},
                                    "TOKEN_MODE"=>if value.to_lowercase()=="link"{"link".into()}else{"content".into()},
                                    "MCAST_IFACE"|"FCC_IFACE"|"RTSP_IFACE"|"MULTICAST_IFACE"|"UPSTREAM_IFACE"=>if valid_iface_name(&value){value}else{String::new()},
                                    "MAC"=>normalize_mac(&value),
                                    _=>value,
                                };
                                c.insert(k.into(),value);
                            }
                        }
                        // TOKEN_MODE / SYMBOLIC_PLAY save independently;
                        // changing one never rewrites the other.
                        if body.get("MCAST_IFACE").is_some(){
                            let v=c.get("MCAST_IFACE").cloned().unwrap_or_default();
                            c.insert("MULTICAST_IFACE".into(),v);
                        }
                        if body.get("generate_token").and_then(|v|v.as_bool()).unwrap_or(false){
                            c.insert("TOKEN".into(),random_hex(16));
                        }
                        save_config(&c);
                        // Token/mode are read from cfg on every request,
                        // so token-only changes apply hot: no restart,
                        // old token dies at once. The response carries
                        // the new token so admin/LuCI pages repaint the
                        // subscription URLs immediately. Anything else
                        // still restarts to apply.
                        let hot=["TOKEN","TOKEN_MODE","SYMBOLIC_PLAY"];
                        let restarting=c.iter().any(|(k,v)|!hot.contains(&k.as_str())
                            &&before.get(k)!=Some(v))
                            ||before.keys().any(|k|!hot.contains(&k.as_str())&&!c.contains_key(k));
                        (restarting,
                         c.get("TOKEN").cloned().unwrap_or_default(),
                         c.get("TOKEN_MODE").cloned().unwrap_or_else(||"content".into()),
                         c.get("SYMBOLIC_PLAY").cloned().unwrap_or_else(||"0".into()),
                         c.get("PORT").cloned().unwrap_or_else(||"7090".into()),
                         c.get("ENABLED").cloned().unwrap_or_else(||"1".into()))
                    };
                    log(&format!("config saved via web UI (restarting={})",restarting));
                    send_json(stream,200,&json!({"ok":true,"restarting":restarting,
                        "TOKEN":token,"TOKEN_MODE":token_mode,"SYMBOLIC_PLAY":symbolic_play,"PORT":port,"ENABLED":enabled}),cors);
                    if restarting{ std::thread::spawn(||{
                        std::thread::sleep(Duration::from_millis(500));
                        if std::path::Path::new("/etc/init.d/iptv-gateway").exists(){
                            let _=std::process::Command::new("/etc/init.d/iptv-gateway").arg("restart").spawn();
                        }else if let Ok(exe)=std::env::current_exe(){
                            let args:Vec<String>=std::env::args().skip(1).collect();
                            unsafe{ libc::execv(std::ffi::CString::new(exe.to_string_lossy().as_bytes()).unwrap().as_ptr(),
                                std::ptr::null()); }
                            let _=args;
                        }
                    }); }
                }
                "/api/login"=>{
                    if !gw.enabled(){
                        return send_json(stream,503,&json!({"error":"iptv-gateway 已停用，请先勾选启用并保存"}),cors);
                    }
                    match gw.operator.ensure_login(true){
                        Ok(_)=>{ gw.save_channel_cache(); send_json(stream,200,&gw.status(),cors) }
                        Err(e)=>send_json(stream,502,&json!({"error":e}),cors),
                    }
                }
                "/api/probe"=>{
                    if !gw.enabled(){
                        return send_json(stream,503,&json!({"error":"iptv-gateway 已停用，请先勾选启用并保存"}),cors);
                    }
                    match parse_multicast(body["addr"].as_str().unwrap_or("")){
                        None=>send_text(stream,400,"bad multicast address",cors),
                        Some((a,p))=>{
                            let secs=body["seconds"].as_f64().unwrap_or(3.0);
                            let id=body["id"].as_str().unwrap_or("").to_string();
                            let uni=if id.is_empty(){None}else{
                                let gw2=gw.clone();
                                Some(std::thread::spawn(move||gw2.probe_unicast(&id)))
                            };
                            let mut r=probe_multicast(&a,p,&gw.hub.iface,secs,0);
                            match uni{
                                Some(h)=>{ let u=h.join().unwrap_or_else(|_|json!({"ok":false}));
                                    r["uni_ok"]=u["ok"].clone(); r["uni_ms"]=u["ms"].clone(); }
                                None=>{ r["uni_ok"]=Value::Null; }
                            }
                            send_json(stream,200,&r,cors)
                        }
                    }
                }
                "/api/disconnect"=>{
                    let id=body["id"].as_u64().unwrap_or(0);
                    let hit=RELAY_CLIENTS.lock().unwrap().iter()
                        .find(|c|c.id==id).map(|c|{c.kill.store(true,Ordering::SeqCst);c.client.clone()});
                    match hit{
                        Some(client)=>{ log(&format!("disconnect requested for client {} (id {})",client,id));
                            send_json(stream,200,&json!({"ok":true,"id":id}),cors) }
                        None=>send_json(stream,404,&json!({"error":"client not found"}),cors),
                    }
                }
                "/api/backup"=>{
                    // Manual refresh only: adding a new file/address
                    // (or pressing refresh) is the only time the
                    // backup m3u is (re)fetched. No timer.
                    let url=body["url"].as_str().unwrap_or("").trim().to_string();
                    let content=body["content"].as_str().unwrap_or("").to_string();
                    let filename=body["filename"].as_str().unwrap_or("backup.m3u").trim().to_string();
                    if !content.is_empty(){
                        match gw.set_backup(&content,&format!("文件 {}",filename)){
                            Ok(n)=>send_json(stream,200,&json!({"ok":true,"count":n,"backup":gw.backup_status()}),cors),
                            Err(e)=>send_json(stream,400,&json!({"error":e}),cors),
                        }
                    }else if !url.is_empty(){
                        if !(url.starts_with("http://")||url.starts_with("https://")){
                            return send_json(stream,400,&json!({"error":"备用源地址须以 http:// 或 https:// 开头"}),cors);
                        }
                        match fetch_backup_url(&url).and_then(|t|gw.set_backup(&t,&format!("网络地址 {}",url))){
                            Ok(n)=>{
                                { let mut c=gw.cfg.lock().unwrap();
                                  c.insert("BACKUP_M3U_URL".into(),url.clone()); save_config(&c); }
                                send_json(stream,200,&json!({"ok":true,"count":n,"backup":gw.backup_status()}),cors)
                            }
                            Err(e)=>send_json(stream,502,&json!({"error":format!("拉取备用源失败：{}",e)}),cors),
                        }
                    }else if body["refresh"].as_bool().unwrap_or(false){
                        let saved=gw.cfg().get("BACKUP_M3U_URL").cloned().unwrap_or_default();
                        if saved.is_empty(){
                            // file-uploaded backup: reload from disk
                            match std::fs::read_to_string(gw.data_path("backup.m3u")){
                                Ok(t)=>{
                                    let src=gw.backup_meta.lock().unwrap().0.clone();
                                    match gw.set_backup(&t,&src){
                                        Ok(n)=>send_json(stream,200,&json!({"ok":true,"count":n,"backup":gw.backup_status()}),cors),
                                        Err(e)=>send_json(stream,400,&json!({"error":e}),cors),
                                    }
                                }
                                Err(_)=>send_json(stream,400,&json!({"error":"还没有备用源，先添加 m3u 文件或网络地址"}),cors),
                            }
                        }else{
                            match fetch_backup_url(&saved).and_then(|t|gw.set_backup(&t,&format!("网络地址 {}",saved))){
                                Ok(n)=>send_json(stream,200,&json!({"ok":true,"count":n,"backup":gw.backup_status()}),cors),
                                Err(e)=>send_json(stream,502,&json!({"error":format!("刷新备用源失败：{}",e)}),cors),
                            }
                        }
                    }else if body["clear"].as_bool().unwrap_or(false){
                        gw.clear_backup();
                        { let mut c=gw.cfg.lock().unwrap();
                          c.insert("BACKUP_M3U_URL".into(),String::new()); save_config(&c); }
                        send_json(stream,200,&json!({"ok":true,"count":0,"backup":gw.backup_status()}),cors)
                    }else{
                        send_json(stream,400,&json!({"error":"需要 url、content、refresh 或 clear"}),cors)
                    }
                }
                "/api/probe_all"=>{
                    let started=gw.start_probe_all(body["seconds"].as_f64().unwrap_or(2.0),
                        body["force"].as_bool().unwrap_or(false));
                    send_json(stream,200,&json!({"started":started}),cors)
                }
                _=>send_text(stream,404,"not found",cors),
            }
        }
    }
}
fn random_hex(n:usize)->String{
    let mut buf=vec![0u8;n];
    if let Ok(mut f)=std::fs::File::open("/dev/urandom"){ let _=f.read_exact(&mut buf); }
    buf.iter().map(|b|format!("{:02x}",b)).collect()
}

// ---- serve + CLI ----
fn serve(cfg:Cfg)->i32{
    set_log_level(&cfg);
    init_log_file(&cfg);
    let gw=match Gateway::new(cfg.clone()){ Ok(g)=>g, Err(e)=>{ eprintln!("error: {}",e); return 1; } };
    let port=cfg_int(&cfg,"PORT",7090) as u16;
    let listen=cfg.get("LISTEN").cloned().unwrap_or_else(||"0.0.0.0".into());
    let listener=match TcpListener::bind((listen.as_str(),port)){
        Ok(l)=>l, Err(e)=>{ eprintln!("bind {}:{} failed: {}",listen,port,e); return 1; } };
    log(&format!("iptv-gateway {} listening on {}:{} (enabled={} live={} catchup={} upstream={} operator={})",
        VERSION,listen,port,cfg_enabled(&cfg),cfg.get("LIVE_MODE").cloned().unwrap_or_default(),
        cfg.get("CATCHUP_MODE").cloned().unwrap_or_default(),cfg.get("UPSTREAM_IFACE").cloned().unwrap_or_default(),
        gw.operator.name()));
    if cfg.get("TOKEN").map(|s|s.is_empty()).unwrap_or(true){
        log("WARNING: TOKEN not set; external access is denied until a token is generated");
    }
    { let gw=gw.clone(); std::thread::spawn(move||gw.login_and_warm()); }
    { let gw=gw.clone(); std::thread::spawn(move||loop{
        std::thread::sleep(Duration::from_secs(120));
        if !gw.enabled()||!gw.operator.configured(){continue;}
        if let Err(e)=gw.operator.heartbeat(){
            log_warn(&format!("heartbeat error: {}",e));
            if let Err(e2)=gw.operator.ensure_login(true){
                log_error(&format!("relogin error: {}",e2));
            }else{ gw.save_channel_cache(); }
        }
    }); }
    let workers=cfg_int(&cfg,"WORKERS",2).clamp(1,64) as usize;
    let (tx,rx)=mpsc::channel::<(TcpStream,String)>();
    let rx=Arc::new(Mutex::new(rx));
    for _ in 0..workers{
        let (gw,rx)=(gw.clone(),rx.clone());
        std::thread::spawn(move||loop{
            let job={ rx.lock().unwrap().recv() };
            match job{ Ok((s,client))=>handle(&gw,s,client), Err(_)=>break }
        });
    }
    log(&format!("workers={} max_clients={} udp_rcvbuf={} buffer_pool={} zerocopy={} mcast_rejoin={}s log_level={}",
        workers,cfg_int(&cfg,"MAX_CLIENTS",10),cfg_int(&cfg,"UDP_RCVBUF_SIZE",4194304),
        cfg_int(&cfg,"BUFFER_POOL_MAX_SIZE",8388608),cfg_zerocopy(&cfg),
        cfg_int(&cfg,"MCAST_REJOIN_INTERVAL",0),cfg.get("LOG_LEVEL").cloned().unwrap_or_default()));
    log(&format!("ifaces mcast={} fcc={} rtsp={} (empty in config = upstream)",
        cfg_iface(&cfg,"MCAST_IFACE"),cfg_iface(&cfg,"FCC_IFACE"),cfg_iface(&cfg,"RTSP_IFACE")));
    for stream in listener.incoming(){
        match stream{
            Ok(s)=>{
                let client=s.peer_addr().map(|a|a.ip().to_string()).unwrap_or_default();
                if tx.send((s,client)).is_err(){break;}
            }
            Err(e)=>log_error(&format!("accept error: {}",e)),
        }
    }
    0
}
fn prompt(label:&str,current:&str)->String{
    print!("{} [{}]: ",label,current);
    let _=std::io::stdout().flush();
    let mut line=String::new();
    let _=std::io::stdin().read_line(&mut line);
    line.trim().to_string()
}
fn cli_setup(mut cfg:Cfg)->i32{
    println!("iptv-gateway 首次配置（密码只写入本机配置文件，不回显）");
    for (key,label) in [("USERID","业务账号 USERID（如 01-xxxxxxxxxxx-01）"),("STBID","机顶盒 STBID"),
        ("MAC","机顶盒 MAC（如 AA:BB:CC:DD:EE:FF）"),("STB_IP","光猫侧 IP STB_IP"),
        ("UPSTREAM_IFACE","光猫侧接口 UPSTREAM_IFACE"),("PORT","服务端口 PORT")]{
        let cur=cfg.get(key).cloned().unwrap_or_default();
        let v=prompt(label,&cur);
        if !v.is_empty(){ cfg.insert(key.into(),v); }
    }
    // password without echo if tty
    let pass={
        unsafe{
            let mut term:libc::termios=std::mem::zeroed();
            let is_tty=libc::isatty(0)==1;
            if is_tty{ libc::tcgetattr(0,&mut term); let mut t2=term; t2.c_lflag&=!libc::ECHO; libc::tcsetattr(0,libc::TCSANOW,&t2); }
            let v=prompt("业务密码 PASS（留空保持不变）","");
            if is_tty{ libc::tcsetattr(0,libc::TCSANOW,&term); println!(); }
            v
        }
    };
    if !pass.is_empty(){ cfg.insert("PASS".into(),pass); }
    if cfg.get("TOKEN").map(|s|s.is_empty()).unwrap_or(true){
        cfg.insert("TOKEN".into(),random_hex(16));
        println!("已生成公网访问令牌（在 Web 管理页可查看/更换）");
    }
    save_config(&cfg);
    println!("已保存到 {}（chmod 600）",config_path());
    println!("启动服务：/etc/init.d/iptv-gateway enable && /etc/init.d/iptv-gateway restart");
    println!("管理页：http://<软路由IP>:{}/",cfg.get("PORT").cloned().unwrap_or_else(||"7090".into()));
    0
}
fn main(){
    let args:Vec<String>=std::env::args().skip(1).collect();
    let cfg=load_config();
    let cmd=args.first().map(|s|s.as_str()).unwrap_or("serve");
    let code=match cmd{
        "serve"=>serve(cfg),
        "setup"=>cli_setup(cfg),
        "status"=>{
            let port=cfg_int(&cfg,"PORT",7090);
            match HttpClient::default().get_text(&format!("http://127.0.0.1:{}/api/status",port),"",5){
                Ok(text)=>{
                    match serde_json::from_str::<Value>(&text){
                        Ok(v)=>{ println!("{}",serde_json::to_string_pretty(&v).unwrap()); 0 }
                        Err(_)=>{ println!("{}",text); 0 }
                    }
                }
                Err(e)=>{ println!("服务未响应（{}）。检查：/etc/init.d/iptv-gateway status；日志：logread | grep iptv-gateway",e); 1 }
            }
        }
        "channels"=>{
            match Gateway::new(cfg){
                Ok(gw)=>{
                    if args.iter().any(|a|a=="--csv"){ print!("{}",gw.multicast_csv()); }
                    else{
                        let channels=gw.channels(false);
                        for c in &channels{ if !c.multicast.is_empty(){
                            println!("{:4} {:<24} {:<8} {} {}",c.number,c.name,c.group,c.multicast,if c.timeshift{"回看"}else{""});
                        } }
                        println!("共 {} 个频道，{} 个组播，{} 个回看",channels.len(),
                            channels.iter().filter(|c|!c.multicast.is_empty()).count(),
                            channels.iter().filter(|c|c.timeshift).count());
                    } 0
                }
                Err(e)=>{ eprintln!("error: {}",e); 1 }
            }
        }
        "probe"=>{
            if args.len()<2{ println!("用法：iptv-gateway probe 239.3.1.129:8008 [秒数]"); 2 }
            else{ match parse_multicast(&args[1]){
                None=>{ println!("地址格式不对，应如 239.3.1.129:8008"); 2 }
                Some((a,p))=>{
                    let iface=cfg_iface(&cfg,"MCAST_IFACE");
                    let secs=args.get(2).and_then(|s|s.parse().ok()).unwrap_or(3.0);
                    let r=probe_multicast(&a,p,&iface,secs,0);
                    println!("{}",serde_json::to_string_pretty(&r).unwrap());
                    if r["ok"].as_bool().unwrap_or(false){0}else{1}
                }
            } }
        }
        "version"|"--version"|"-V"=>{ println!("iptv-gateway {}",VERSION); 0 }
        _=>{ println!("用法：iptv-gateway [serve|setup|status|channels [--csv]|probe <组播地址> [秒数]|version]"); 2 }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod ring_tests{
    use super::*;
    fn group(cap:usize)->Arc<Group>{
        Arc::new(Group{addr:"239.0.0.1".into(),port:1234,
            ring:Mutex::new(Ring::new(cap)),
            notify:Condvar::new(),clients:AtomicUsize::new(1),positions:Mutex::new(HashMap::new()),
            packets:AtomicU64::new(0),bytes:AtomicU64::new(0),dropped:AtomicU64::new(0),
            started:Instant::now(),last_client:Mutex::new(Instant::now()),
            stop:AtomicBool::new(false),alive:AtomicBool::new(true),ever_client:AtomicBool::new(true),sample:Mutex::new((Instant::now(),0))})
    }
    #[test]
    fn mac_normalized_to_colon_format(){
        assert_eq!(normalize_mac("aabbccddeeff"),"AA:BB:CC:DD:EE:FF");
        assert_eq!(normalize_mac("AA:BB:CC:DD:EE:FF"),"AA:BB:CC:DD:EE:FF");
        assert_eq!(normalize_mac("aa-bb-cc-dd-ee-ff"),"AA:BB:CC:DD:EE:FF");
        assert_eq!(normalize_mac(""),"");
    }
    #[test]
    fn wrap_read_correct(){
        let g=group(4096);
        let mut cur=Cursor::new(g.clone(),0);
        { let mut r=g.ring.lock().unwrap(); r.write(&vec![7u8;8000]); }
        // lag 8000 > cap 4096 -> skip to head-1024, batch is all 7s
        let b=cur.read_batch(Duration::from_secs(1)).unwrap().unwrap();
        assert_eq!(b.len(),1024);
        assert!(b.iter().all(|&x|x==7));
        assert_eq!(g.dropped.load(Ordering::Relaxed),8000-1024);
        assert_eq!(cur.pos,8000);
    }
    #[test]
    fn precache_and_live(){
        let g=group(1024*1024);
        { let mut r=g.ring.lock().unwrap(); r.write(&vec![3u8;600000]); }
        // simulate subscribe precache position: head - cap/2
        let mut cur=Cursor::new(g.clone(),600000-524288);
        let b=cur.read_batch(Duration::from_secs(1)).unwrap().unwrap();
        assert_eq!(b.len(),65536);
        assert!(b.iter().all(|&x|x==3));
    }
    #[test]
    fn sendfile_segments_wrap(){
        // file ring (tmpfs) -> zerocopy batch is sendfile segments; on a
        // host without /tmp mmap it degrades to Copy and the test skips
        let g=group(8192);
        { let mut r=g.ring.lock().unwrap();
          r.write(&vec![9u8;8000]); r.write(&vec![5u8;1000]); }
        let mut cur=Cursor::new(g.clone(),7000);
        match cur.next_batch(Duration::from_secs(1),true).unwrap().unwrap(){
            Batch::File{fd,segs}=>{
                assert_eq!(segs.len(),2); // wraps ring end
                assert_eq!(segs[0],(7000,1192));
                assert_eq!(segs[1],(0,808));
                assert_eq!(cur.pos,9000);
                // actually sendfile over a socketpair and verify bytes
                let (mut a,b)=std::os::unix::net::UnixStream::pair().unwrap();
                let bs:std::net::TcpStream=unsafe{ std::os::unix::io::FromRawFd::from_raw_fd(b.as_raw_fd()) };
                std::mem::forget(b);
                for (off,n) in segs{ sendfile_all(&bs,fd,off,n).unwrap(); }
                drop(bs);
                let mut got=vec![0u8;2000];
                a.read_exact(&mut got).unwrap();
                assert!(got[..1000].iter().all(|&x|x==9));
                assert!(got[1000..].iter().all(|&x|x==5));
            }
            Batch::Copy(v)=>{ assert_eq!(v.len(),2000); }
        }
    }
    #[test]
    fn backup_parse_match_rank(){
        let text="#EXTM3U\n#EXTINF:-1 tvg-id=\"CCTV1\" group-title=\"央视\",CCTV-1标清\nudp://239.9.9.1:1000\n#EXTINF:-1,CCTV-1高清\nrtp://239.9.9.2:2000\n#EXTINF:-1,CCTV-1 4K超高清\nudp://239.9.9.3:3000\n#EXTINF:-1,湖南卫视高清\nhttp://192.168.8.1:5140/udp/239.9.9.4:4000\n#EXTINF:-1,CCTV1高清\n#EXTVLCOPT:http-user-agent=TestUA\n#EXTVLCOPT:http-referrer=https://example.com/\nhttp://example.com/cctv1.m3u8\n#EXTINF:-1,坏行\nrtmp://example.com/x\n";
        let rows=parse_backup_m3u(text);
        assert_eq!(rows.len(),5);
        // http live backup line kept, headers captured, no multicast
        let http=rows.iter().find(|c|c.url=="http://example.com/cctv1.m3u8").unwrap();
        assert!(http.multicast.is_empty());
        assert!(http.headers.contains("User-Agent: TestUA"));
        assert!(http.headers.contains("Referer: https://example.com/"));
        let primary=vec![Channel{id:"id1".into(),name:"CCTV-1高清".into(),multicast:"239.3.1.129:8008".into(),
            epg_name:"CCTV1".into(),..Default::default()}];
        let hits=backup_for(&primary,&rows);
        // same channel only, 4K backup first, then HD, then SD
        assert_eq!(hits.iter().map(|c|if c.multicast.is_empty(){c.url.as_str()}else{c.multicast.as_str()}).collect::<Vec<_>>(),
            vec!["239.9.9.3:3000","239.9.9.2:2000","http://example.com/cctv1.m3u8","239.9.9.1:1000"]);
        // a backup line identical to the primary is not a backup
        let same=parse_backup_m3u("#EXTINF:-1,CCTV-1高清\nudp://239.3.1.129:8008\n");
        assert!(backup_for(&primary,&same).is_empty());
        assert_eq!(backup_match_key("CCTV-1高清"),backup_match_key("CCTV1"));
    }
    #[test]
    fn hls_backup_parse(){
        // master: highest bandwidth variant wins, relative resolved
        let master="#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=800000\nlow/index.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=5000000\nhi/index.m3u8?tok=1\n";
        let pl=parse_hls(master,"http://example.com/live/master.m3u8");
        assert_eq!(pl.variant.as_deref(),Some("http://example.com/live/hi/index.m3u8?tok=1"));
        // media: sequence, segments, target, relative + absolute paths
        let media="#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXT-X-MEDIA-SEQUENCE:100\n#EXTINF:4,\nseg100.ts\n#EXTINF:4,\n/abs/seg101.ts\n";
        let pl=parse_hls(media,"http://example.com/live/hi/index.m3u8?tok=1");
        assert_eq!(pl.target,4.0);
        assert_eq!(pl.segments,vec![(100,"http://example.com/live/hi/seg100.ts".to_string()),
            (101,"http://example.com/abs/seg101.ts".to_string())]);
        assert!(!pl.endlist&&!pl.encrypted);
        let enc="#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"k.key\"\n#EXTINF:4,\na.ts\n#EXT-X-ENDLIST\n";
        let pl=parse_hls(enc,"https://example.com/x.m3u8");
        assert!(pl.encrypted&&pl.endlist);
        assert_eq!(resolve_url("https://a.com/p/q.m3u8","//cdn.com/s.ts"),"https://cdn.com/s.ts");
    }
    #[test]
    fn gzip_etag_negotiation(){
        let mk=|ae:Option<&str>|{ let mut headers=HashMap::new();
            if let Some(v)=ae{ headers.insert("accept-encoding".into(),v.into()); }
            Req{method:"GET".into(),path:"/epg.xml".into(),query:HashMap::new(),headers,body:vec![],client:"127.0.0.1".into()} };
        assert!(accepts_gzip(&mk(Some("gzip"))));
        assert!(accepts_gzip(&mk(Some("deflate, gzip;q=0.8"))));
        assert!(accepts_gzip(&mk(Some("*"))));
        assert!(!accepts_gzip(&mk(Some("gzip;q=0"))));
        assert!(!accepts_gzip(&mk(Some("gzip;q=0, *"))));
        assert!(!accepts_gzip(&mk(Some("deflate"))));
        assert!(!accepts_gzip(&mk(None)));
        // ETag stable per body, changes with body, weak comparison
        let body=b"<tv><channel id=\"x\"/></tv>".repeat(100);
        let etag=body_etag(&body);
        assert_eq!(etag,body_etag(&body));
        assert_ne!(etag,body_etag(b"other"));
        assert!(etag_matches(&etag,&etag));
        assert!(etag_matches(etag.strip_prefix("W/").unwrap(),&etag));
        assert!(etag_matches(&format!("\"nope\", {}",etag),&etag));
        assert!(etag_matches("*",&etag));
        assert!(!etag_matches("\"nope\"",&etag));
        // gzip round-trips to the identity body and actually shrinks it
        let gz=gzip_cached(&etag,&body).unwrap();
        assert!(gz.len()<body.len());
        let mut dec=flate2::read::GzDecoder::new(&gz[..]);
        let mut out=Vec::new(); dec.read_to_end(&mut out).unwrap();
        assert_eq!(out,body);
        // second call is the cached copy
        assert!(Arc::ptr_eq(&gz,&gzip_cached(&etag,&body).unwrap()));
    }
    #[test]
    fn logo_local_first_url_and_name_guard(){
        let mut c=Channel::default(); c.name="CCTV-1高清".into();
        assert_eq!(logo_url("192.168.8.1",7090,"",&c),"http://192.168.8.1:7090/logo/CCTV1.png");
        assert_eq!(logo_url("h",7090,"/t/x",&c),"http://h:7090/t/x/logo/CCTV1.png");
        assert!(valid_logo_name("CCTV1")); assert!(valid_logo_name("北京卫视"));
        assert!(!valid_logo_name("../etc")); assert!(!valid_logo_name("a/b")); assert!(!valid_logo_name(""));
    }
    #[test]
    fn symbolic_independent_of_token_mode(){
        // defaults = current software settings (no account/token values)
        let d: std::collections::HashMap<_,_> = defaults().into_iter().collect();
        for (k,v) in [("MERGE_CHANNELS","1"),("TOKEN_MODE","content"),("SYMBOLIC_PLAY","0"),
            ("LIVE_MODE","builtin"),("CATCHUP_MODE","builtin"),("ZEROCOPY","1"),
            ("MAX_CLIENTS","10"),("WORKERS","2"),("UDP_RCVBUF_SIZE","4194304"),
            ("BUFFER_POOL_MAX_SIZE","8388608"),("MCAST_REJOIN_INTERVAL","0"),("LOG_LEVEL","info"),
            ("MCAST_IFACE",""),("FCC_IFACE",""),("RTSP_IFACE",""),("TOKEN",""),("USERID",""),("PASS","")] {
            assert_eq!(d.get(k), Some(&v), "default {k}");
        }
        // all four TOKEN_MODE x SYMBOLIC_PLAY combos keep their own value
        for (mode,sym,want) in [("content","1",true),("content","0",false),
                                ("link","1",true),("link","0",false)]{
            let mut cfg:Cfg=defaults().into_iter().map(|(k,v)|(k.into(),v.into())).collect();
            cfg.insert("TOKEN_MODE".into(),mode.into());
            cfg.insert("SYMBOLIC_PLAY".into(),sym.into());
            assert_eq!(symbolic_enabled(&cfg,None),want,"{}+{}",mode,sym);
            assert_eq!(cfg.get("TOKEN_MODE").unwrap(),mode);
        }
        let mut cfg:Cfg=defaults().into_iter().map(|(k,v)|(k.into(),v.into())).collect();
        cfg.insert("SYMBOLIC_PLAY".into(),"0".into());
        assert!(symbolic_enabled(&cfg,Some(true)));
        cfg.insert("SYMBOLIC_PLAY".into(),"1".into());
        assert!(!symbolic_enabled(&cfg,Some(false)));
    }
    #[test]
    fn service_label_name_above_udp_address(){
        assert_eq!(service_label("BRTV生活高清","239.3.1.144:3005"),"BRTV生活高清\nudp://239.3.1.144:3005");
        assert_eq!(service_label("","239.3.1.144:3005"),"udp://239.3.1.144:3005");
    }
    #[test]
    fn device_ip_mac_parse(){
        let arp="IP address HW type Flags HW address Mask Device\n192.168.8.117 0x1 0x2 40:5b:d8:81:2e:4b * br-lan\n";
        let leases="1798799999 aa:bb:cc:dd:ee:ff 192.168.8.120 host *\n";
        let m=parse_ip_mac(arp,leases);
        assert_eq!(m["192.168.8.117"],"405BD8812E4B");
        assert_eq!(m["192.168.8.120"],"AABBCCDDEEFF");
        assert_eq!(norm_mac("00:00:00:00:00:00"),"");
    }
    #[test]
    fn relay_client_stats_register_and_count(){
        let (stat,guard)=register_client("192.168.8.9","测试频道","组播传输中");
        let before=RELAY_TOTAL_BYTES.load(Ordering::Relaxed);
        stat_send(&stat,1000,Ok(())).unwrap();
        assert_eq!(stat.bytes.load(Ordering::Relaxed),1000);
        assert_eq!(RELAY_TOTAL_BYTES.load(Ordering::Relaxed),before+1000);
        assert!(RELAY_CLIENTS.lock().unwrap().iter().any(|c|c.id==stat.id));
        drop(guard);
        assert!(!RELAY_CLIENTS.lock().unwrap().iter().any(|c|c.id==stat.id));
    }
    #[test]
    fn stall_times_out(){
        let g=group(1024);
        let mut cur=Cursor::new(g,0);
        assert!(cur.read_batch(Duration::from_millis(200)).unwrap().is_none());
        assert!(!cur.wait_first(Duration::from_millis(100)));
    }

    #[test]
    fn idle_leaves_immediately_no_retention(){
        let g=group(4096);
        assert!(!g.idle()); // one client watching
        g.clients.store(0,Ordering::SeqCst);
        assert!(g.idle()); // last viewer gone -> leave at once, no 20s wait
        g.ever_client.store(false,Ordering::SeqCst);
        assert!(!g.idle()); // just created, first cursor not yet registered
    }
    #[test]
    fn ring_lru_keeps_three_stopped(){
        let hub=Hub::new(String::new(),&Cfg::new());
        for i in 0..6u16{
            let g=group(4096);
            g.clients.store(0,Ordering::SeqCst);
            g.alive.store(false,Ordering::SeqCst);
            *g.last_client.lock().unwrap()=Instant::now()-Duration::from_secs((6-i) as u64);
            hub.groups.lock().unwrap().insert((format!("239.0.0.{}",i),1234),g);
        }
        hub.prune_idle();
        let groups=hub.groups.lock().unwrap();
        assert_eq!(groups.len(),3);
        assert!(groups.contains_key(&("239.0.0.5".to_string(),1234)));
        assert!(!groups.contains_key(&("239.0.0.0".to_string(),1234)));
    }
    #[test]
    fn pool_usage_is_real_lag_not_wrapped_head(){
        // ring wrapped many times over: usage must be cursor lag,
        // not 100% (head.min(cap) bug)
        let hub=Hub::new(String::new(),&Cfg::new());
        let g=group(8192);
        { let mut r=g.ring.lock().unwrap(); r.write(&vec![1u8;100000]); }
        let mut cur=Cursor::new(g.clone(),100000-64);
        hub.groups.lock().unwrap().insert(("239.0.0.1".into(),1234),g.clone());
        let (rows,used_kb,total_kb,_,_)=hub.relay_groups(&HashMap::new(),&[]);
        assert_eq!(rows.len(),1);
        assert_eq!(rows[0]["poolUsedKb"].as_u64().unwrap(),0); // 64B lag -> 0KB
        assert_eq!(rows[0]["poolTotalKb"].as_u64().unwrap(),8);
        assert_eq!((used_kb,total_kb),(0,8));
        // slowest viewer decides: add a lagging cursor 4KB behind
        let _slow=Cursor::new(g.clone(),100000-4096);
        let (rows,used_kb,_,_,_)=hub.relay_groups(&HashMap::new(),&[]);
        assert_eq!(rows[0]["poolUsedKb"].as_u64().unwrap(),4);
        assert_eq!(used_kb,4);
        cur.pos=100000; cur.sync_pos();
    }
    #[test]
    fn probe_auto_only_when_no_cache(){
        assert!(probe_auto_allowed(false)); // no data: auto-probe
        assert!(!probe_auto_allowed(true)); // any cache: never re-probe on open
    }
    #[test]
    fn rtsp_batch_coalesces_packets(){
        let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr=listener.local_addr().unwrap();
        let writer=std::thread::spawn(move||{
            let (mut sock,_)=listener.accept().unwrap();
            // 60 interleaved RTP frames, each 1316B TS payload
            for _ in 0..60{
                let mut frame=vec![b'$',0,0,0];
                let mut rtp=vec![0x80u8,0x21,0,1,0,0,0,0,0,0,0,1];
                rtp.extend_from_slice(&vec![0x47u8;1316]);
                let len=rtp.len() as u16;
                frame[2]=(len>>8) as u8; frame[3]=len as u8;
                frame.extend_from_slice(&rtp);
                sock.write_all(&frame).unwrap();
            }
            std::thread::sleep(Duration::from_millis(300));
        });
        let sock=TcpStream::connect(addr).unwrap();
        let mut rtsp=Rtsp{sock,buf:Vec::with_capacity(131072),pos:0,cseq:0,
            session:String::new(),url:String::new(),opened:true};
        let mut out:Vec<u8>=Vec::with_capacity(65536);
        assert!(rtsp.next_batch(&mut out));
        // coalesced well beyond one 1316B packet, TS sync intact
        assert!(out.len()>=50*1316,"batch only {}",out.len());
        assert!(out.iter().all(|&x|x==0x47));
        writer.join().unwrap();
    }
    #[test]
    fn log_retention_7_days(){
        assert_eq!(days_from_civil(1970,1,1),0);
        assert_eq!(days_from_civil(2027,1,8)-days_from_civil(2027,1,1),7);
        assert_eq!(log_file_day("iptv-gateway-2027-01-01.log"),Some(days_from_civil(2027,1,1)));
        assert_eq!(log_file_day("other.log"),None);
        // today + previous 6 days kept, 7+ days ago pruned
        let today=days_from_civil(2027,1,8);
        assert!(today-log_file_day("iptv-gateway-2027-01-02.log").unwrap()<LOG_RETAIN_DAYS);
        assert!(today-log_file_day("iptv-gateway-2027-01-01.log").unwrap()>=LOG_RETAIN_DAYS);
    }
}
