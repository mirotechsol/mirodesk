using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace MiroDesk
{
    /// <summary>Hardware / software / health collection through WMI and the registry. Every probe is isolated: one failing class never breaks the report.</summary>
    public static class Inventory
    {
        static IEnumerable<ManagementObject> Q(string wql, string scope = @"root\cimv2")
        {
            var list = new List<ManagementObject>();
            try
            {
                using (var s = new ManagementObjectSearcher(new ManagementScope(scope), new ObjectQuery(wql)))
                {
                    s.Options.Timeout = TimeSpan.FromSeconds(20);
                    foreach (ManagementObject o in s.Get()) list.Add(o);
                }
            }
            catch (Exception e) { Util.Log("WMI " + wql + ": " + e.Message); }
            return list;
        }
        static string S(ManagementObject o, string p) { try { var v = o[p]; return v == null ? "" : Convert.ToString(v).Trim(); } catch { return ""; } }
        static long L(ManagementObject o, string p) { try { var v = o[p]; return v == null ? 0 : Convert.ToInt64(v); } catch { return 0; } }
        static double Gb(long bytes) { return Math.Round(bytes / 1073741824.0, 1); }
        static T Try<T>(Func<T> f) where T : class { try { return f(); } catch (Exception e) { Util.Log("inventory: " + e.Message); return null; } }

        // ---------- light data, sent with every heartbeat ----------
        public static Dictionary<string, object> SystemInfo()
        {
            var d = new Dictionary<string, object>();
            d["hostname"] = Environment.MachineName;
            foreach (var o in Q("SELECT Caption, Version, BuildNumber, LastBootUpTime FROM Win32_OperatingSystem"))
            {
                d["os"] = S(o, "Caption");
                d["os_build"] = DisplayVersion() + " " + S(o, "BuildNumber");
                try { d["boot_ts"] = new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(S(o, "LastBootUpTime"))).ToUnixTimeSeconds(); } catch { }
            }
            foreach (var o in Q("SELECT UserName, Domain, Manufacturer, Model, TotalPhysicalMemory FROM Win32_ComputerSystem"))
            {
                d["user"] = S(o, "UserName");
                d["domain"] = S(o, "Domain");
                d["manufacturer"] = S(o, "Manufacturer");
                d["model"] = S(o, "Model");
                d["ram_gb"] = Gb(L(o, "TotalPhysicalMemory"));
            }
            foreach (var o in Q("SELECT SerialNumber FROM Win32_BIOS")) d["serial"] = S(o, "SerialNumber");
            foreach (var o in Q("SELECT Name FROM Win32_Processor")) { d["cpu"] = S(o, "Name"); break; }
            var vols = Volumes();
            d["disk_total_gb"] = Math.Round(vols.Sum(v => (double)v["size_gb"]), 1);
            d["disk_free_gb"] = Math.Round(vols.Sum(v => (double)v["free_gb"]), 1);
            var ips = LocalIps();
            d["local_ip"] = string.Join(", ", ips.Select(x => x.Item1));
            d["mac"] = ips.Select(x => x.Item2).FirstOrDefault() ?? "";
            return d;
        }
        static string DisplayVersion()
        {
            try { using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion")) return Convert.ToString(k.GetValue("DisplayVersion") ?? k.GetValue("ReleaseId") ?? ""); }
            catch { return ""; }
        }
        static List<Tuple<string, string>> LocalIps()
        {
            var r = new List<Tuple<string, string>>();
            try
            {
                foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (n.OperationalStatus != OperationalStatus.Up || n.NetworkInterfaceType == NetworkInterfaceType.Loopback || n.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    var p = n.GetIPProperties();
                    if (p.GatewayAddresses.Count == 0) continue;
                    foreach (var a in p.UnicastAddresses)
                        if (a.Address.AddressFamily == AddressFamily.InterNetwork)
                            r.Add(Tuple.Create(a.Address.ToString(), string.Join(":", n.GetPhysicalAddress().GetAddressBytes().Select(b => b.ToString("X2")))));
                }
            }
            catch { }
            return r;
        }
        public static List<Dictionary<string, object>> Volumes()
        {
            var r = new List<Dictionary<string, object>>();
            foreach (var di in DriveInfo.GetDrives())
            {
                try
                {
                    if (di.DriveType != DriveType.Fixed || !di.IsReady || di.TotalSize < 4L * 1073741824) continue;
                    r.Add(new Dictionary<string, object> { { "letter", di.Name.TrimEnd('\\') }, { "label", di.VolumeLabel }, { "size_gb", Gb(di.TotalSize) }, { "free_gb", Gb(di.AvailableFreeSpace) } });
                }
                catch { }
            }
            return r;
        }

        [StructLayout(LayoutKind.Sequential)]
        class MEMORYSTATUSEX { public uint dwLength = 64; public uint dwMemoryLoad; public ulong ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual; }
        [DllImport("kernel32.dll")] static extern bool GlobalMemoryStatusEx([In, Out] MEMORYSTATUSEX m);
        static PerformanceCounter cpuCounter;
        public static Dictionary<string, object> Metrics()
        {
            var d = new Dictionary<string, object>();
            try
            {
                if (cpuCounter == null) { cpuCounter = new PerformanceCounter("Processor Information", "% Processor Utility", "_Total"); cpuCounter.NextValue(); global::System.Threading.Thread.Sleep(1000); }
                d["cpu"] = Math.Round(Math.Min(100, cpuCounter.NextValue()), 1);
            }
            catch
            {
                try { foreach (var o in Q("SELECT LoadPercentage FROM Win32_Processor")) { d["cpu"] = L(o, "LoadPercentage"); break; } } catch { }
            }
            try { var m = new MEMORYSTATUSEX(); if (GlobalMemoryStatusEx(m)) d["ram"] = (int)m.dwMemoryLoad; } catch { }
            try
            {
                foreach (var o in Q("SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature", @"root\wmi"))
                { var t = L(o, "CurrentTemperature") / 10.0 - 273.15; if (t > 0 && t < 120) { d["temp"] = Math.Round(t, 1); break; } }
            }
            catch { }
            return d;
        }

        public static List<Dictionary<string, object>> Antivirus()
        {
            var r = new List<Dictionary<string, object>>();
            foreach (var o in Q("SELECT displayName, productState FROM AntiVirusProduct", @"root\SecurityCenter2"))
            {
                var st = (int)L(o, "productState");
                // productState: byte 2 = on/off (0x10 = on), byte 3 = definitions (0x00 = up to date)
                r.Add(new Dictionary<string, object> { { "name", S(o, "displayName") }, { "enabled", ((st >> 8) & 0xF0) == 0x10 }, { "uptodate", (st & 0xF0) == 0 } });
            }
            return r;
        }
        public static bool PendingReboot()
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")) if (k != null) return true;
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")) if (k != null) return true;
            }
            catch { }
            return false;
        }

        // ---------- full inventory, every few hours ----------
        public static Dictionary<string, object> Hardware()
        {
            var hw = new Dictionary<string, object>();
            hw["cpu"] = Try(() => { foreach (var o in Q("SELECT Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed FROM Win32_Processor")) return (object)new Dictionary<string, object> { { "name", S(o, "Name") }, { "cores", L(o, "NumberOfCores") }, { "threads", L(o, "NumberOfLogicalProcessors") }, { "mhz", L(o, "MaxClockSpeed") } }; return null; });
            hw["memory"] = Try(() =>
            {
                var mods = Q("SELECT DeviceLocator, Capacity, SMBIOSMemoryType, Speed, ConfiguredClockSpeed, Manufacturer FROM Win32_PhysicalMemory").Select(o => new Dictionary<string, object> {
                    { "slot", S(o, "DeviceLocator") }, { "gb", Gb(L(o, "Capacity")) }, { "type", MemType((int)L(o, "SMBIOSMemoryType")) },
                    { "mhz", L(o, "ConfiguredClockSpeed") > 0 ? L(o, "ConfiguredClockSpeed") : L(o, "Speed") }, { "maker", S(o, "Manufacturer") } }).ToList();
                long slots = 0;
                foreach (var o in Q("SELECT MemoryDevices FROM Win32_PhysicalMemoryArray")) slots += L(o, "MemoryDevices");
                return (object)new Dictionary<string, object> { { "total_gb", Math.Round(mods.Sum(m => (double)m["gb"]), 1) }, { "slots_used", mods.Count }, { "slots_total", slots }, { "modules", mods } };
            });
            hw["disks"] = Try(() => (object)Disks());
            hw["volumes"] = Volumes();
            hw["board"] = Try(() => { foreach (var o in Q("SELECT Manufacturer, Product FROM Win32_BaseBoard")) return (object)new Dictionary<string, object> { { "maker", S(o, "Manufacturer") }, { "model", S(o, "Product") } }; return null; });
            hw["bios"] = Try(() =>
            {
                foreach (var o in Q("SELECT Manufacturer, SMBIOSBIOSVersion, ReleaseDate FROM Win32_BIOS"))
                {
                    string date = ""; try { date = ManagementDateTimeConverter.ToDateTime(S(o, "ReleaseDate")).ToString("yyyy-MM-dd"); } catch { }
                    return (object)new Dictionary<string, object> { { "vendor", S(o, "Manufacturer") }, { "version", S(o, "SMBIOSBIOSVersion") }, { "date", date } };
                }
                return null;
            });
            hw["tpm"] = Try(() => { foreach (var o in Q("SELECT SpecVersion, IsEnabled_InitialValue FROM Win32_Tpm", @"root\cimv2\Security\MicrosoftTpm")) return (object)(S(o, "SpecVersion").Split(',')[0]); return "לא נמצא"; });
            hw["secure_boot"] = Try(() => { using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State")) return k == null ? null : (object)(Convert.ToInt32(k.GetValue("UEFISecureBootEnabled", 0)) == 1); });
            hw["gpus"] = Try(() => (object)Q("SELECT Name, AdapterRAM, DriverVersion FROM Win32_VideoController").Select(o => new Dictionary<string, object> { { "name", S(o, "Name") }, { "ram_mb", L(o, "AdapterRAM") / 1048576 }, { "driver", S(o, "DriverVersion") } }).ToList());
            hw["nics"] = Try(() => (object)Nics());
            hw["monitors"] = Try(() => (object)Monitors());
            hw["battery"] = Try(() => { foreach (var o in Q("SELECT EstimatedChargeRemaining FROM Win32_Battery")) return (object)new Dictionary<string, object> { { "charge_pct", L(o, "EstimatedChargeRemaining") }, { "health_pct", BatteryHealth() } }; return null; });
            hw["av"] = Antivirus();
            hw["bitlocker"] = Try(() => { foreach (var o in Q("SELECT DriveLetter, ProtectionStatus FROM Win32_EncryptableVolume WHERE DriveLetter='C:'", @"root\cimv2\Security\MicrosoftVolumeEncryption")) return (object)(L(o, "ProtectionStatus") == 1 ? "מופעל" : "כבוי"); return null; });
            hw["firewall"] = Try(() => { using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile")) return k == null ? null : (object)(Convert.ToInt32(k.GetValue("EnableFirewall", 0)) == 1 ? "פעילה" : "כבויה"); });
            return hw;
        }
        static string MemType(int t) { switch (t) { case 20: return "DDR"; case 21: return "DDR2"; case 24: return "DDR3"; case 26: return "DDR4"; case 34: return "DDR5"; case 35: return "LPDDR5"; default: return ""; } }
        static List<Dictionary<string, object>> Disks()
        {
            var r = new List<Dictionary<string, object>>();
            // modern Storage API: media type, bus, health
            var storage = @"root\Microsoft\Windows\Storage";
            var rel = new Dictionary<string, ManagementObject>();
            foreach (var o in Q("SELECT DeviceId, Temperature, Wear FROM MSFT_StorageReliabilityCounter", storage)) rel[S(o, "DeviceId")] = o;
            foreach (var o in Q("SELECT DeviceId, FriendlyName, SerialNumber, Size, MediaType, BusType, HealthStatus FROM MSFT_PhysicalDisk", storage))
            {
                var media = (int)L(o, "MediaType"); var bus = (int)L(o, "BusType"); var health = (int)L(o, "HealthStatus");
                var d = new Dictionary<string, object> {
                    { "model", S(o, "FriendlyName") }, { "serial", S(o, "SerialNumber") }, { "size_gb", Math.Round(L(o, "Size") / 1e9) },
                    { "media", media == 4 ? "SSD" : media == 3 ? "HDD" : "" }, { "bus", bus == 17 ? "NVMe" : bus == 11 ? "SATA" : bus == 7 ? "USB" : bus == 8 ? "RAID" : "" },
                    { "smart_ok", health == 0 ? (object)true : health == 2 ? (object)false : null }, { "health", health == 0 ? "Healthy" : health == 1 ? "Warning" : health == 2 ? "Unhealthy" : "" } };
                ManagementObject rc;
                if (rel.TryGetValue(S(o, "DeviceId"), out rc)) { var t = L(rc, "Temperature"); if (t > 0) d["temp_c"] = t; var w = L(rc, "Wear"); if (w > 0) d["wear_pct"] = w; }
                r.Add(d);
            }
            if (r.Count > 0)
            {
                // classic SMART prediction (root\wmi) overrides health when a failure is predicted
                foreach (var o in Q("SELECT InstanceName, PredictFailure FROM MSStorageDriver_FailurePredictStatus", @"root\wmi"))
                    if (Convert.ToBoolean(o["PredictFailure"] ?? false)) foreach (var d in r) if (S(o, "InstanceName").IndexOf(Convert.ToString(d["model"]).Split(' ')[0], StringComparison.OrdinalIgnoreCase) >= 0) d["smart_ok"] = false;
                return r;
            }
            foreach (var o in Q("SELECT Model, SerialNumber, Size, InterfaceType, Status FROM Win32_DiskDrive"))
                r.Add(new Dictionary<string, object> { { "model", S(o, "Model") }, { "serial", S(o, "SerialNumber") }, { "size_gb", Math.Round(L(o, "Size") / 1e9) }, { "bus", S(o, "InterfaceType") }, { "smart_ok", S(o, "Status") == "OK" ? (object)true : S(o, "Status") == "Pred Fail" ? (object)false : null } });
            return r;
        }
        static List<Dictionary<string, object>> Nics()
        {
            var r = new List<Dictionary<string, object>>();
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.NetworkInterfaceType == NetworkInterfaceType.Loopback || n.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                if (n.Description.IndexOf("Virtual", StringComparison.OrdinalIgnoreCase) >= 0 || n.Description.IndexOf("Hyper-V", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                var ip = n.GetIPProperties().UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork).Select(a => a.Address.ToString()).FirstOrDefault();
                r.Add(new Dictionary<string, object> { { "name", n.Description }, { "ip", ip ?? "" }, { "mac", string.Join(":", n.GetPhysicalAddress().GetAddressBytes().Select(b => b.ToString("X2"))) },
                    { "speed_mbps", n.OperationalStatus == OperationalStatus.Up ? n.Speed / 1000000 : 0 }, { "up", n.OperationalStatus == OperationalStatus.Up } });
            }
            return r;
        }
        static string Dec(ManagementObject o, string p)
        {
            try { var a = o[p] as ushort[]; return a == null ? "" : new string(a.TakeWhile(c => c != 0).Select(c => (char)c).ToArray()).Trim(); } catch { return ""; }
        }
        static List<Dictionary<string, object>> Monitors()
        {
            return Q("SELECT ManufacturerName, UserFriendlyName, SerialNumberID FROM WmiMonitorID", @"root\wmi")
                .Select(o => new Dictionary<string, object> { { "maker", Dec(o, "ManufacturerName") }, { "model", Dec(o, "UserFriendlyName") }, { "serial", Dec(o, "SerialNumberID") } }).ToList();
        }
        static object BatteryHealth()
        {
            long design = 0, full = 0;
            foreach (var o in Q("SELECT DesignedCapacity FROM BatteryStaticData", @"root\wmi")) design = L(o, "DesignedCapacity");
            foreach (var o in Q("SELECT FullChargedCapacity FROM BatteryFullChargedCapacity", @"root\wmi")) full = L(o, "FullChargedCapacity");
            return design > 0 && full > 0 ? (object)Math.Min(100, (int)(full * 100 / design)) : null;
        }

        // ---------- installed software (machine-wide + every loaded user hive) ----------
        public static List<Dictionary<string, object>> Software()
        {
            var seen = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
            Action<RegistryKey, string> scan = (root, path) =>
            {
                try
                {
                    using (var k = root.OpenSubKey(path))
                    {
                        if (k == null) return;
                        foreach (var sub in k.GetSubKeyNames())
                        {
                            using (var s = k.OpenSubKey(sub))
                            {
                                if (s == null) continue;
                                var name = Convert.ToString(s.GetValue("DisplayName") ?? "").Trim();
                                if (name.Length == 0 || Convert.ToInt32(s.GetValue("SystemComponent", 0)) == 1 || s.GetValue("ParentKeyName") != null) continue;
                                if (name.StartsWith("Update for", StringComparison.OrdinalIgnoreCase) || name.StartsWith("Security Update", StringComparison.OrdinalIgnoreCase)) continue;
                                if (seen.ContainsKey(name)) continue;
                                var date = Convert.ToString(s.GetValue("InstallDate") ?? "");
                                if (date.Length == 8) date = date.Substring(0, 4) + "-" + date.Substring(4, 2) + "-" + date.Substring(6, 2); else date = "";
                                seen[name] = new Dictionary<string, object> { { "name", name }, { "version", Convert.ToString(s.GetValue("DisplayVersion") ?? "") }, { "publisher", Convert.ToString(s.GetValue("Publisher") ?? "") }, { "installed_on", date } };
                            }
                        }
                    }
                }
                catch { }
            };
            const string U = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
            foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
                using (var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view)) scan(hklm, U);
            using (var hku = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64))
                foreach (var sid in hku.GetSubKeyNames().Where(x => x.StartsWith("S-1-5-21-") && !x.EndsWith("_Classes"))) scan(hku, sid + "\\" + U);
            return seen.Values.OrderBy(x => (string)x["name"]).ToList();
        }
    }
}
