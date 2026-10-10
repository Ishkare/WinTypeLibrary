
import WinTypeLibrary
from WinTypeLibrary import Hooks,Elevate,WinInfo,WinProcess
#print(WinProcess.GetPidForName("cmd.exe"))
#print(WinProcess.GetPrivileges(16124))
#print(Elevate.Elevator("cmd.exe"))
#print(WinProcess.EnablePrivilege(16124,"SeDebugPrivilege","SeBackupPrivilege"))
print(WinProcess.GetByPid(47474))