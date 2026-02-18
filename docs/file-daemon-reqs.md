Requirements:
Create a daemon that will listen to actions taken by a target process and react to it. When the target process reads a file, the daemon should scan the file for any dangerous shell commands or network call commands. Any results found should be notified to the user through a system notification with a "approve / deny" button, and halt the target process until a decision is made.

Non-functional requirements:
- minimal resource usage
- fast execution to limit user impact
- able to specify an application (like claude-code), then create a listener whenever a process of this application is created.
