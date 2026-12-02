# QuickElev
Easy way to get a system command prompt on Windows; Much faster and lighter than PsExec.

Works by cloning the tokens of Protected Process Light (PPL) processes.

![Tool Output](tool_output.PNG)

![Tool Output](system_shell.PNG)

## Deep Dive

Windows processes that need to be protected from injection, virtual memory dumping, or other techniques that may lead to a compromise in confidentiality or integrity are given a Protected Process (PP) designation.[^source1] Starting with Windows 8.1, a new type of PP level was introduced specifically for third-party antimalware solutions, since these were a "frequent target of malware", showing the great importance of these protection levels.[^source2]

Process Protection Light (PPL) is a lower level of PP, but it protects many important Windows processes. Namely, ```services.exe```, ```svchost.exe```, ```wininit.exe``` and others. These all run under the ```NT AUTHORITY\SYSTEM``` account. 

This was discovered with Windows' ProcessExplorer tool.[^source3]

On a test conducted on Windows' ```svchost.exe```, which was confirmed to run with PPL protection, a non-Administrator account failed to call ```OpenProcess``` with any of the following desired accesses:

- PROCESS_ALL_ACCESS,
- PROCESS_CREATE_PROCESS,
- PROCESS_CREATE_THREAD,
- PROCESS_DUP_HANDLE,
- PROCESS_QUERY_INFORMATION,
- PROCESS_QUERY_LIMITED_INFORMATION,
- PROCESS_SET_INFORMATION,
- PROCESS_SET_QUOTA,
- PROCESS_SUSPEND_RESUME,
- PROCESS_TERMINATE,
- PROCESS_VM_OPERATION,
- PROCESS_VM_READ,
- PROCESS_VM_WRITE,
- SYNCHRONIZE

An Administrator was able to open just ```PROCESS_QUERY_LIMITED_INFORMATION```.

By enabling SeDebugPrivilege from an Administrator account by manually rebuilding a token, all desired accesses were permitted, meaning any Administrator process can indirectly clone the token of a PPL process and apply it to its own process. This works since SeDebugPrivilege natively bypasses DACLs and ACEs,[^source4], which govern access to Windows objects depending on the accessing security token.[^source5] 

Since many PPL processes run under ```NT AUTHORITY\SYSTEM```, this also allows a user to elevate from Administrator to a process with more privileged token privileges and a higher privileged account. 

Despite this, PPL processes are still user-mode processes and as such, can't interact with the kernel.[^source6] Additionally, when a token is cloned, its PPL protection is taken away.

[^source1]: Uday Mitall (2025). *Quick introduction to Protected Processes and Protected Process Light for red team professionals*. [Blog Post](https://www.100daysofredteam.com/p/quick-introduction-to-protected-processes-protected-process-light-red-team)

[^source2]: Microsoft (2022). *Protecting anti-malware services*. [Official Documentation](https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-)

[^source3]: Mark Russinovich (2026). *Process Explorer v17.21*. [SysInternals Tool](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer)

[^source4]: Microsoft (2025). *Process Security and Access Rights*. [Official Documentation](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)

[^source5]: Microsoft (2025). *DACLs and ACEs*. [Official Documentation](https://learn.microsoft.com/en-us/windows/win32/secauthz/dacls-and-aces)

[^source6]: Microsoft (2025). *Protected Process Light*. [Official Documentation](https://www.bordergate.co.uk/process-protection-light/)




