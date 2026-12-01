using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

class MonitorApp
{
    // Fixed-width pointer fields match the x64 Windows ABI. Build.cmd targets x64.
    [StructLayout(LayoutKind.Sequential)]
    struct SystemInfo {
        public ushort architecture, reserved;
        public uint page;
        public long min, max, mask;
        public uint processors, processorType, granularity;
        public ushort level, revision;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct MemoryStatus {
        public uint length, load;
        public ulong total, available, pageTotal, pageAvailable, virtualTotal, virtualAvailable, extended;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Performance {
        public uint size;
        public ulong commit, limit, peak, physical, available, cache, kernel, paged, nonpaged, page;
        public uint handles, processes, threads;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Counters {
        public uint size, faults;
        public ulong peakWS, ws, peakPaged, paged, peakNonpaged, nonpaged, pagefile, peakPagefile, privateBytes;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Region {
        public long address, allocation;
        public uint initialProtection;
        public long size;
        public uint state, protection, type;
    }
    [DllImport("kernel32")] static extern void GetSystemInfo(out SystemInfo info);
    [DllImport("kernel32",SetLastError=true)] static extern bool GlobalMemoryStatusEx(ref MemoryStatus mem);
    [DllImport("psapi",SetLastError=true)] static extern bool GetPerformanceInfo(ref Performance perf, uint size);
    [DllImport("psapi",SetLastError=true)] static extern bool GetProcessMemoryInfo(IntPtr handle, ref Counters data, uint size);
    [DllImport("kernel32",SetLastError=true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32",SetLastError=true)] static extern long VirtualQueryEx(IntPtr handle, long address, out Region region, long length);
    [DllImport("kernel32",SetLastError=true)] static extern IntPtr VirtualAlloc(IntPtr address, long size, uint flags, uint protection);
    [DllImport("kernel32",SetLastError=true)] static extern bool VirtualFree(IntPtr address, long size, uint flags);

    const int experimentSize = 64 * 1024 * 1024;
    static readonly int self = Process.GetCurrentProcess().Id;
    static readonly string results = Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"results");
    static SystemInfo system;
    static IntPtr handle, block;
    static int pid, stage, offset;
    static string targetName, notice = "";
    static readonly string[] stages = {"基线","已保留","已提交","已逐页写入","已释放"};
    static void Check(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    static string Hex(long n) { return "0x" + n.ToString("X12"); }
    static string MiB(ulong n) { return (n / 1048576.0).ToString("F1"); }
    static string State(uint s) { return s==0x1000?"COMMIT":s==0x2000?"RESERVE":"FREE"; }
    static string Kind(uint t) { return t==0x20000?"PRIVATE":t==0x40000?"MAPPED":t==0x1000000?"IMAGE":"-"; }
    static string Protect(uint p) {
        string[] names={"NOACCESS","R","RW","WC","X","XR","XRW","XWC"};
        uint baseValue=p&255;
        for(int i=0;i<names.Length;i++)
            if(baseValue==(1u<<i)) return names[i]+((p&256)!=0?"+GUARD":"")+((p&512)!=0?"+NC":"")+((p&1024)!=0?"+WCACHE":"");
        return p==0?"-":"0x"+p.ToString("X");
    }
    static void Select(int id) {
        string name;
        using(Process p=Process.GetProcessById(id)) name=p.ProcessName;
        IntPtr next=OpenProcess(0x400,false,id);
        Check(next!=IntPtr.Zero);
        if(handle!=IntPtr.Zero) CloseHandle(handle);
        handle=next; pid=id; targetName=name; offset=0;
    }
    static void Advance() {
        if(pid!=self) Select(self);
        if(stage==0 || stage==4) {
            block=VirtualAlloc(IntPtr.Zero,experimentSize,0x2000,4);
            Check(block!=IntPtr.Zero); stage=1;
        } else if(stage==1) {
            Check(VirtualAlloc(block,experimentSize,0x1000,4)!=IntPtr.Zero); stage=2;
        } else if(stage==2) {
            for(int i=0;i<experimentSize;i+=(int)system.page) Marshal.WriteByte(block,i,1);
            stage=3;
        } else {
            Check(VirtualFree(block,0,0x8000)); stage=4;
        }
    }
    static List<Region> Map() {
        var rows=new List<Region>();
        int length=Marshal.SizeOf(typeof(Region));
        long cursor=0;
        while(cursor<=system.max) {
            Region r;
            if(VirtualQueryEx(handle,cursor,out r,length)==0) {
                int error=Marshal.GetLastWin32Error();
                if(error==87 && rows.Count>0) break;
                throw new Win32Exception(error);
            }
            long next=checked(r.address+r.size);
            if(next<=cursor) throw new InvalidDataException("地址区间无进展");
            rows.Add(r); cursor=next;
        }
        return rows;
    }
    static string Sample(bool save) {
        MemoryStatus m=new MemoryStatus(); m.length=(uint)Marshal.SizeOf(m);
        Check(GlobalMemoryStatusEx(ref m));
        Performance p=new Performance(); p.size=(uint)Marshal.SizeOf(p);
        Check(GetPerformanceInfo(ref p,p.size));
        var b=new StringBuilder();
        b.AppendLine("Windows 内存监视器   "+DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")+"   |   x64   |   约 1 秒刷新");
        b.AppendFormat("系统用户态地址范围 {0} .. {1}（含末地址）\n页大小 {2} B   分配粒度 {3} B   逻辑处理器 {4}\n",
            Hex(system.min),Hex(system.max),system.page,system.granularity,system.processors);
        b.AppendFormat("物理内存 MiB   总量 {0}   已用 {1}   可用 {2}   负载 {3}%\n",
            MiB(m.total),MiB(m.total-m.available),MiB(m.available),m.load);
        b.AppendFormat("系统提交 MiB   已提交 {0}   上限 {1}   峰值 {2}   内核池(分页/非分页) {3}/{4}\n",
            MiB(p.commit*p.page),MiB(p.limit*p.page),MiB(p.peak*p.page),MiB(p.paged*p.page),MiB(p.nonpaged*p.page));
        b.AppendFormat("目标 {0}   PID {1}   |   本程序 PID {2}   |   自测阶段 {3}\n",targetName,pid,self,stages[stage]);
        var csv=new StringBuilder("Start,EndExclusive,Bytes,State,Type,Protection\r\n");
        try {
            Counters c=new Counters(); c.size=(uint)Marshal.SizeOf(c);
            Check(GetProcessMemoryInfo(handle,ref c,c.size));
            var rows=Map();
            b.AppendFormat("工作集 MiB   当前 {0}   峰值 {1}   私有提交 {2}   累计缺页 {3}\n",MiB(c.ws),MiB(c.peakWS),MiB(c.privateBytes),c.faults);
            ulong free=0,reserve=0,commit=0;
            string observed="-";
            foreach(Region r in rows) {
                if(r.state==0x1000) commit+=(ulong)r.size;
                else if(r.state==0x2000) reserve+=(ulong)r.size;
                else free+=(ulong)r.size;
                if(pid==self && block!=IntPtr.Zero && block.ToInt64()>=r.address && block.ToInt64()<r.address+r.size) observed=State(r.state);
                if(save) csv.AppendFormat("{0},{1},{2},{3},{4},{5}\r\n",Hex(r.address),Hex(r.address+r.size),r.size,State(r.state),Kind(r.type),Protect(r.protection));
            }
            b.AppendFormat("地址区间 {0} 个   合计 MiB   FREE {1}   RESERVE {2}   COMMIT {3}\n",rows.Count,MiB(free),MiB(reserve),MiB(commit));
            b.AppendLine("自测块基址 "+Hex(block.ToInt64())+"   此次查询状态 "+observed);
            offset=Math.Min(offset,((rows.Count-1)/8)*8);
            b.AppendLine("区间 "+(offset+1)+"–"+Math.Min(rows.Count,offset+8)+"   起始地址         结束地址(不含)     字节数        状态     类型     保护");
            for(int i=offset;i<Math.Min(offset+8,rows.Count);i++) {
                Region r=rows[i];
                b.AppendFormat("{0,5}  {1}   {2}   {3,14}  {4,-7}  {5,-7}  {6}\n",i+1,Hex(r.address),Hex(r.address+r.size),r.size,State(r.state),Kind(r.type),Protect(r.protection));
            }
        } catch(Win32Exception e) {
            if(save) throw;
            b.AppendLine("目标不可查询，请按 P 更换进程。"+e.Message);
        }
        if(save) {
            Directory.CreateDirectory(results);
            string prefix=Path.Combine(results,DateTime.Now.ToString("yyyyMMdd-HHmmss-fff")+"-"+pid+"-"+stages[stage]);
            File.WriteAllText(prefix+".csv",csv.ToString(),Encoding.UTF8);
            File.WriteAllText(prefix+".txt",b.ToString(),Encoding.UTF8);
            notice="已保存到 results："+Path.GetFileName(prefix);
        }
        return b.ToString();
    }
    static void Main(string[] args) {
        Console.OutputEncoding=Encoding.UTF8;
        GetSystemInfo(out system);
        try {
            Select(self);
            if(args.Length==1 && args[0]=="--test") {
                for(int i=0;i<5;i++) { if(i>0) Advance(); Console.WriteLine(Sample(true)); }
                return;
            }
            while(true) {
                Console.Clear(); Console.WriteLine(Sample(false));
                Console.WriteLine("P 输入 PID | H 本进程 | ← → 翻页 | D 下一实验阶段并保存 | S 保存快照 | Q 退出");
                Console.WriteLine(notice);
                for(int tick=0;tick<10 && !Console.KeyAvailable;tick++) Thread.Sleep(100);
                if(!Console.KeyAvailable) continue;
                ConsoleKey key=Console.ReadKey(true).Key;
                try {
                    if(key==ConsoleKey.Q) break;
                    if(key==ConsoleKey.P) {
                        Console.Write("输入任务管理器“详细信息”中的 PID：");
                        int id;
                        if(int.TryParse(Console.ReadLine(),out id)) Select(id);
                        else notice="请输入十进制 PID";
                    }
                    if(key==ConsoleKey.H) Select(self);
                    if(key==ConsoleKey.LeftArrow) offset=Math.Max(0,offset-8);
                    if(key==ConsoleKey.RightArrow) offset+=8;
                    if(key==ConsoleKey.D) { Advance(); Sample(true); }
                    if(key==ConsoleKey.S) Sample(true);
                } catch(Exception e) { notice=e.Message; }
            }
        } finally {
            if(stage>=1 && stage<=3) VirtualFree(block,0,0x8000);
            if(handle!=IntPtr.Zero) CloseHandle(handle);
        }
    }
}
