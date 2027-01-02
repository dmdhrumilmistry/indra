# Start here

New to indra? Follow this page from top to bottom. You will install three things, press one button, and
read one report. You only copy and paste.

## What is indra?

indra is a **team of security helpers for your code**. The helpers are AI agents, such as Claude Code.

1. You say what you want: "check my code for security problems".
2. The helpers read your code, look for problems and double-check each one.
3. You get a report that says what is wrong, where it is, and how to fix it.

You can watch them work in your browser, in a page called the **console**.

> Only check code that is yours, or that you have permission to check.

## Step 1: Install Claude Code

indra tells an AI agent what to do, so you need one. We use Claude Code here.

Install it from [claude.com/claude-code](https://claude.com/claude-code). Then open a terminal, type
this and sign in:

```bash
claude
```

**It worked if** Claude Code opens and waits for you to type.

> **What is a terminal?** A window where you type commands. On Windows open **PowerShell**. On a Mac open
> **Terminal**.

## Step 2: Give Claude the security skills

Type these two lines **inside Claude Code**, one at a time:

```
/plugin marketplace add dmdhrumilmistry/indra
/plugin install indra@indra
```

**It worked if** you type `/indra` and Claude Code suggests it. If it does not, close Claude Code and open
it again.

## Step 3: Install the indra program

Leave Claude Code (type `/exit`). Paste **one** of these into the terminal.

Mac or Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/install.ps1 | iex
```

Close the terminal, open a new one, and check:

```bash
indra --version
```

**It worked if** you see `indra` and a number.

## Step 4: Open the console

Go to the folder that holds your code, then start indra:

```bash
cd my-project
indra serve --open
```

**It worked if** your browser opens a page like this one:

<p align="center"><img src="../assets/screenshots/welcome.png" alt="The welcome page: what do you want to do first?" width="760"></p>

Keep the terminal open. Closing it turns the console off.

## Step 5: Do a practice run

A practice run only makes a plan. It does not check or change your code.

The first time, the console asks what you want to do. (Later: **Help**, then **Show me how to start**.)

1. Choose **Check my code for problems**, then **Next**.
2. Choose your project's folder, then **Next**.
3. Choose **Practice run**, then **Start**.

**It worked if** the agent answers with a plan: a list of steps.

## Step 6: Do your first real check

1. In the menu on the left, click **Run an agent**.
2. Under **Start from**, choose **Full security review**.
3. Check that **Folder** is your project.
4. Click **Run**.

<p align="center"><img src="../assets/screenshots/launch.png" alt="The Run an agent page with Full security review chosen" width="760"></p>

If the agent needs your permission for something, it stops and asks. Read the question. To say yes, hold
the **Hold to allow** button for a moment. To say no, click **Deny**.

> **This uses your AI plan or API credit.** A full review of a big project can use a lot. For a smaller
> first try, choose **Hunt SQLi and access control** instead: it looks for two kinds of problem only.

## Step 7: Read the report

Click **Findings** in the menu. The worst problems are at the top. Click one to see what can go wrong, how
to fix it, and what to do next.

<p align="center"><img src="../assets/screenshots/findings.png" alt="The Findings page: the list, and one finding with how to fix it" width="760"></p>

| You see | It means |
|---|---|
| **critical** or **high** | Fix this first |
| **medium** or **low** | Fix this later |
| **verified** | The helpers double-checked it and believe it is real |
| **needs-runtime** | It may be real. A person has to try it in a running test copy to be sure |
| **false-positive** | They looked again and it is not a problem |

For each one, decide: **Confirm** it, or say why it is a **False alarm**. Then follow it until it is
fixed: [Track findings](guides/findings.md).

The report is also saved in your project, in `.security-harness/`.

## You did it. What next?

| I want to... | Go to |
|---|---|
| See everything indra can do | [What can indra do?](features.md) |
| Learn what each button is for | [A tour of the console](console-tour.md) |
| Fix the problems it found | [Fix what was found](usage.md#fix-what-was-found) |
| Look up a strange word | [Words explained](glossary.md) |
| Get unstuck | [When something goes wrong](troubleshooting.md) |
