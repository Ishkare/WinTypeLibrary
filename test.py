
import WinTypeLibrary
from WinTypeLibrary import Hooks,Elevate,WinInfo,WinProcess
#print(WinProcess.GetPidForName("cmd.exe"))
#print(WinProcess.GetPrivileges(11816))
#print(Elevate.Elevator("cmd.exe"))
#print(WinProcess.EnablePrivilege(11816,"SeDebugPrivilege"))
print(WinProcess.GetByPid(848))
