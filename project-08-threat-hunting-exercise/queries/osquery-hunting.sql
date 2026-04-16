-- ============================================================
-- osquery-hunting.sql
-- Project 08: Threat Hunting Exercise
-- MarkKings Group LLC | By Akam Dasi
--
-- PURPOSE: OSQuery SQL queries for hunting LotL (Living-off-the-Land)
--          attack techniques. Run in osqueryi interactive shell or
--          as scheduled queries in osqueryd.
--
-- USAGE: Copy individual queries into osqueryi shell
--        OR add to osquery.conf as scheduled queries
--
-- MITRE ATT&CK techniques covered:
--   T1059.001 - PowerShell
--   T1059.003 - Windows Command Shell
--   T1047     - Windows Management Instrumentation (WMI)
--   T1105     - Ingress Tool Transfer (certutil, bitsadmin)
--   T1218     - System Binary Proxy Execution (regsvr32, mshta, rundll32)
--   T1053.005 - Scheduled Task
--   T1547.001 - Registry Run Keys
--   T1021     - Remote Services
--   T1070     - Indicator Removal
-- ============================================================


-- ============================================================
-- CATEGORY 1: PROCESS EXECUTION (T1059)
-- ============================================================

-- 1.1 All PowerShell processes currently running
SELECT 
    p.name,
    p.pid,
    p.cmdline,
    p.path,
    p.parent AS parent_pid,
    pp.name AS parent_name,
    p.start_time
FROM processes p
LEFT JOIN processes pp ON p.parent = pp.pid
WHERE p.name LIKE '%powershell%'
ORDER BY p.start_time DESC;

-- 1.2 PowerShell with encoded commands (HIGH suspicion)
SELECT 
    p.name,
    p.pid,
    p.cmdline,
    p.path,
    pp.name AS parent_name,
    p.start_time
FROM processes p
LEFT JOIN processes pp ON p.parent = pp.pid
WHERE p.name LIKE '%powershell%'
  AND (
    lower(p.cmdline) LIKE '%-encodedcommand%'
    OR lower(p.cmdline) LIKE '%-enc %'
    OR lower(p.cmdline) LIKE '%-e %'
    OR lower(p.cmdline) LIKE '%-nop%'
    OR lower(p.cmdline) LIKE '%-hidden%'
    OR lower(p.cmdline) LIKE '%-windowstyle hidden%'
  );

-- 1.3 CMD processes (suspicious if parent is unusual service)
SELECT
    p.name,
    p.pid,
    p.cmdline,
    pp.name AS parent_name,
    pp.path AS parent_path
FROM processes p
LEFT JOIN processes pp ON p.parent = pp.pid
WHERE p.name = 'cmd.exe'
  AND pp.name NOT IN ('explorer.exe', 'cmd.exe', 'conhost.exe', 'powershell.exe')
ORDER BY p.start_time DESC;

-- 1.4 Scripting interpreters (wscript, cscript, mshta)
SELECT 
    name,
    pid,
    cmdline,
    path,
    parent AS parent_pid
FROM processes
WHERE name IN ('wscript.exe', 'cscript.exe', 'mshta.exe')
ORDER BY start_time DESC;


-- ============================================================
-- CATEGORY 2: WMI ABUSE (T1047)
-- ============================================================

-- 2.1 WMIC processes currently running
SELECT 
    p.name,
    p.pid,
    p.cmdline,
    pp.name AS parent_name,
    p.start_time
FROM processes p
LEFT JOIN processes pp ON p.parent = pp.pid
WHERE p.name LIKE '%wmic%'
ORDER BY p.start_time DESC;

-- 2.2 Processes spawned by WMI (wmiprvse.exe as parent)
SELECT
    p.name,
    p.pid,
    p.path,
    p.cmdline,
    pp.name AS parent_name
FROM processes p
JOIN processes pp ON p.parent = pp.pid
WHERE pp.name = 'WmiPrvSE.exe'
ORDER BY p.start_time DESC;

-- 2.3 WMI persistent subscriptions (potential persistence)
SELECT * FROM wmi_event_filters;
SELECT * FROM wmi_filter_consumer_binding;
SELECT * FROM wmi_script_event_consumers;


-- ============================================================
-- CATEGORY 3: FILE TRANSFER (T1105) - certutil, bitsadmin
-- ============================================================

-- 3.1 Certutil processes (any execution is notable)
SELECT
    p.name,
    p.pid,
    p.cmdline,
    pp.name AS parent_name,
    p.start_time
FROM processes p
LEFT JOIN processes pp ON p.parent = pp.pid
WHERE lower(p.name) LIKE '%certutil%';

-- 3.2 BITS jobs currently active
SELECT 
    id,
    job_name,
    owner,
    state,
    download_size,
    bytes_downloaded,
    url
FROM bits_jobs;

-- 3.3 Bitsadmin processes
SELECT
    p.name,
    p.pid,
    p.cmdline,
    p.start_time
FROM processes p
WHERE lower(p.name) LIKE '%bitsadmin%';


-- ============================================================
-- CATEGORY 4: SYSTEM BINARY PROXY EXECUTION (T1218)
-- ============================================================

-- 4.1 Regsvr32 (can load remote DLLs via COM)
SELECT
    p.name,
    p.pid,
    p.cmdline,
    pp.name AS parent_name,
    p.start_time
FROM processes p
LEFT JOIN processes pp ON p.parent = pp.pid
WHERE lower(p.name) LIKE '%regsvr32%';

-- 4.2 Rundll32 (used to execute malicious DLLs)
SELECT
    p.name,
    p.pid,
    p.cmdline,
    pp.name AS parent_name,
    p.start_time
FROM processes p
LEFT JOIN processes pp ON p.parent = pp.pid
WHERE lower(p.name) LIKE '%rundll32%'
  AND lower(p.cmdline) NOT LIKE '%system32%'
  AND lower(p.cmdline) NOT LIKE '%syswow64%';

-- 4.3 InstallUtil (can execute .NET code)
SELECT
    p.name,
    p.pid,
    p.cmdline,
    p.start_time
FROM processes p
WHERE lower(p.name) LIKE '%installutil%';


-- ============================================================
-- CATEGORY 5: NETWORK CONNECTIONS
-- ============================================================

-- 5.1 PowerShell with network connections (C2 hunting)
SELECT
    p.name,
    p.pid,
    p.cmdline,
    n.local_address,
    n.local_port,
    n.remote_address,
    n.remote_port,
    n.state
FROM processes p
JOIN process_open_sockets n ON p.pid = n.pid
WHERE p.name LIKE '%powershell%'
  AND n.remote_address NOT IN ('0.0.0.0', '::1', '127.0.0.1');

-- 5.2 All processes with external network connections
SELECT
    p.name,
    p.pid,
    p.path,
    n.remote_address,
    n.remote_port,
    n.state
FROM processes p
JOIN process_open_sockets n ON p.pid = n.pid
WHERE n.remote_address NOT IN ('0.0.0.0', '::1', '127.0.0.1', '')
  AND n.remote_address NOT LIKE '10.%'
  AND n.remote_address NOT LIKE '192.168.%'
  AND n.remote_address NOT LIKE '172.16%'
  AND n.state = 'ESTABLISHED'
ORDER BY p.name;

-- 5.3 Listening ports with process info
SELECT
    p.name,
    p.pid,
    p.path,
    n.local_address,
    n.local_port,
    n.protocol
FROM processes p
JOIN listening_ports n ON p.pid = n.pid
WHERE n.local_port NOT IN (80, 443, 135, 445, 139, 3389, 5040)
ORDER BY n.local_port;


-- ============================================================
-- CATEGORY 6: PERSISTENCE (T1053.005, T1547.001)
-- ============================================================

-- 6.1 Scheduled tasks
SELECT
    name,
    action,
    enabled,
    run_on_demand,
    hidden
FROM scheduled_tasks
WHERE enabled = 1
  AND action NOT LIKE '%system32%'
  AND action NOT LIKE '%syswow64%'
ORDER BY name;

-- 6.2 Registry Run keys
SELECT
    name,
    data,
    type,
    path
FROM registry
WHERE key LIKE '%\CurrentVersion\Run%'
   OR key LIKE '%\CurrentVersion\RunOnce%';

-- 6.3 Autostart entries
SELECT
    name,
    path,
    args,
    source,
    status,
    username
FROM startup_items;

-- 6.4 Browser extensions (potential persistence / data theft)
SELECT
    uid,
    name,
    identifier,
    version,
    path
FROM chrome_extensions
LIMIT 50;


-- ============================================================
-- CATEGORY 7: CREDENTIAL ACCESS
-- ============================================================

-- 7.1 Check for suspicious SAM/NTDS access attempts
SELECT
    p.name,
    p.pid,
    p.cmdline
FROM processes p
WHERE lower(p.cmdline) LIKE '%sam%'
   OR lower(p.cmdline) LIKE '%ntds.dit%'
   OR lower(p.cmdline) LIKE '%lsass%'
   OR lower(p.cmdline) LIKE '%mimikatz%'
   OR lower(p.cmdline) LIKE '%sekurlsa%';

-- 7.2 Users with administrator privileges
SELECT
    u.username,
    u.uid,
    u.shell,
    gm.groupname
FROM users u
JOIN group_members gm ON u.username = gm.username
WHERE gm.groupname = 'Administrators';


-- ============================================================
-- CATEGORY 8: INDICATOR REMOVAL (T1070)
-- ============================================================

-- 8.1 Check if event logs have been recently cleared
SELECT
    c.path,
    c.mtime,
    c.ctime,
    c.size
FROM file c
WHERE c.path LIKE 'C:\Windows\System32\winevt\Logs\%.evtx'
ORDER BY c.mtime DESC
LIMIT 20;


-- ============================================================
-- CATEGORY 9: LATERAL MOVEMENT (T1021)
-- ============================================================

-- 9.1 Logged-in users and remote sessions
SELECT 
    username,
    tty,
    host,
    time
FROM logged_in_users;

-- 9.2 SMB shares
SELECT 
    name,
    path,
    description,
    status
FROM shared_resources;

-- 9.3 RDP sessions and history (Windows)
SELECT
    key,
    data
FROM registry
WHERE path LIKE '%Software\Microsoft\Terminal Server Client\Servers%';


-- ============================================================
-- HUNTING SUMMARY QUERY — Run to get overview
-- ============================================================

-- Overview: Running process count by name, sorted by frequency
SELECT name, COUNT(*) as instance_count
FROM processes
GROUP BY name
ORDER BY instance_count DESC
LIMIT 30;
