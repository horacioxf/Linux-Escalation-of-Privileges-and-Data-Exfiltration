# Linux Escalation of Privileges and Data Exfiltration

## Platforms and Languages Levered

- Ubuntu Server 22.04 LTS
- EDR Platform: Microsoft Defender for Endpoint
- Kusto Query Language (KQL)
- Azure Blob Storage

## Scenario

Company A has been noticing some PII information about employees might be getting leaked because of recent phishing attempts that have been perpetrated. Such information includes address, email address, and phone number. All of this information is stored on a linux server as a hidden file where only the root/sudo users have read and write access. There was a report by another employee the other day of a fellow employee messing with the computer while the root administrator was in the bathroom. The company has decided to investigate this.

## Steps Taken

### 1. Searched the DeviceFileEvents

Using the DeviceFileEvents table, I qeuried for any successful file creations within the past seven days.

**Query:**

```kql
DeviceFileEvents
| where DeviceName contains "linux-machine"
| where ActionType == "FileCreated"
| order by Timestamp desc 
```

<img width="1544" height="293" alt="image" src="https://github.com/user-attachments/assets/fd486dbb-ca18-4822-b38a-ca798f97056e" />

Investigating the results, I discovered a file named `super_secret_script.sh` that was created at `2025-10-20T20:48:46.44604Z`. The file was opened using the unix command `nano`, which is used to utilize the command-line text editor. The script was first created using `touch` at the timestamp `2025-10-20T18:25:59.028101Z`. 

**Query:**

```kql
DeviceFileEvents
| where DeviceName contains "linux-machine"
| where ActionType == "FileCreated"
| project Timestamp, DeviceName, InitiatingProcessCommandLine, InitiatingProcessParentFileName
| order by Timestamp desc
```

<img width="1280" height="194" alt="image" src="https://github.com/user-attachments/assets/fed91306-700a-4350-8c99-b8d09de93a2f" />

With the query used above, I discovered that there was a command executed at the sudo level, `usermod -aG sudo john_doe`. This command adds the user `john_doe` to the sudo group, this suggests that a bad actor created this account and escalated the privileges for it in order to use it as a backdoor and maintain persistence. 

### 2. Searched the DeviceProcessEvents For Script Execution

I investigate the `DeviceProcessEvents` table to look for any activities involving the execution of the script found earlier, `super_secret_script.sh`. I discovered that there was an `InitiatingProcessCommandLine` with the syntax `/bin/bash ./super_secret_script.sh` at `2025-10-20T21:37:59.152095Z`. This tells me that the bash interpreter had to be used to executed the script. 

**Query:** 

```kql
DeviceProcessEvents
| where DeviceName contains "linux-machine"
| where InitiatingProcessCommandLine contains ".sh"
| project Timestamp, DeviceName, ActionType, InitiatingProcessCommandLine
| order by Timestamp asc
```

<img width="1389" height="372" alt="image" src="https://github.com/user-attachments/assets/e4370def-d346-4c80-97ea-bab9daf26c01" />

Using the timestamp I discovered, I look for any other activities that happend after the execution of the script and discovered proccesses that communicate with an azure blob storage. This communication involves a account named `linuxvm001`, an account key, a container named `linuxvmcontainer`, a file path leading to a file named `.my_secret_file.txt` and a file named `target_file`. 

**Query:** 

```kql
DeviceProcessEvents
| where DeviceName contains "linux-machine"
| where Timestamp >= datetime(2025-10-20T21:37:59.152095Z)
| project Timestamp, DeviceName, ActionType, InitiatingProcessCommandLine
| order by Timestamp asc
```

<img width="1621" height="373" alt="image" src="https://github.com/user-attachments/assets/ca58bc1d-f49b-4181-85b6-ff493fadf369" />

When auditing the VM, the script `super_secret_script.sh` wasn't discovered. This leads to the conclusion that the script was deleted by the attacker. To confirm this theory, I continued investigating process events involving the script.
I then discovered that the command `rm -- ./script_secret_script.sh` was executed at `2025-10-20T21:38:02.701503Z`, which was the exact time the script was executed. This leads me to believe that the script had a self-deleting function in it, `rm -- $0`, which is a command used at the end of scripts to self-delete after performing the intended function. 

**Query:**

```kql
DeviceProcessEvents
| where DeviceName contains "linux-machine"
| where ProcessCommandLine contains "super_secret_script.sh"
| project Timestamp, FileName, ActionType, ProcessCommandLine
| order by Timestamp desc
```

<img width="1635" height="178" alt="image" src="https://github.com/user-attachments/assets/27ccd6d3-fd23-4aee-8232-12442a806560" />


### 3. Searching DeviceNetworkEvents

Investigating the `DeviceNetworkEvents` table, I discovered a `ConnectionRequest` to azure involving the details discovered for an azure blob storage account followed by a `ConnectionSuccess`. 

**Query:**

```kql
DeviceNetworkEvents
| where DeviceName contains "linux-machine"
| where Timestamp >= datetime(2025-10-20T21:37:59.152095Z)
| project Timestamp, ActionType, InitiatingProcessCommandLine
| order by Timestamp asc
```

<img width="1616" height="140" alt="image" src="https://github.com/user-attachments/assets/ec1b03ae-5807-41de-8b0c-9067495815bf" />

## Chronological Event Timeline

### 1. File creation: super_secret_script.sh
- **Timestamp:** 2025-10-20T18:25:59.028101Z
- **Event:** The user created a file titled `super_secret_script.sh` using the command `touch` in Linux.
- **Action:** Bash script created.
- **File Path:** /home/pageone/super_secret_script.sh

### 2. Opening script and modifying it.
- **Timestamp:** 2025-10-20T21:37:34.479286Z
- **Event:** The user modifies the script `super_secret_script.sh` using `nano` in Linux.
- **Action:** Bash script opened in nano editor and has commands written in it.
- **File Path:** /home/pageone/super_secret_script.sh

### 3. Process Execution: super_secret_script.sh execution
- **Timestamp:** 2025-10-20T21:37:59.021431Z
- **Event:** The user executes the script `super_secret_script.sh`.
- **Action:** Script execution.
- **File Path:** /home/pageone/super_secret_script.sh

### 4. Escalation of privilege: Granting john_doe sudo perms
- **Timestamp:** 2025-10-20T21:38:02.701503Z
- **Event:** The script grants sudo permissions to the user `john_doe`.
- **Action:** Escalation of privilege
- **File Path:** /home/pageone/super_secret_script.sh

### 5. Network Request to upload file to Azure Blob Storage Account
- **Timestamp:** 2025-10-20T21:38:02.810418Z
- **Event: The script uploaded the file `.my_secret_file.txt` to an Azure Blob Storage account named `linuxvm001` through Azure CLI.
- **Action:** Exfiltration of PII data.
- **File Path:** /home/pageone/.secret_data/.my_secret_file.txt

### 6. Removal of Evidence
- **Timestamp:** 2025-10-20T21:38:02.701503Z
- **Event:** The script deletes itself using the command `rm --$0`.
- **Action:** Removal of evidence by deleting script.

## Summary
A bad actor gained access to the root account and installed a script. The script was used to upload sensitive information onto an Azure Blob Storage account, grant backdoor access by elevating a compromised accounts permissions to sudo, delete itself to remove any evidence of a script.

## Response Taken
The account that performed the exfiltration has been suspended, further instructions are being decided by management. The sudo privileges of the account were also removed just in case. This report was provided to managemnet to support their decision. 
