# AmniGuard — Quick Test Guide

A short, step-by-step guide for testing AmniGuard.

---

## ⚠ Important test-folder rule

**DO NOT** monitor:

* the AmniGuard app folder itself
* the folder where the database is stored
* the whole Desktop
* Downloads / Documents / system folders with many files

Use only a clean test folder that **you** prepared on your own PC.

> **Path placeholder:** wherever this guide writes `<TestFolder>`,
> replace it with the **full path to your own test folder**, for example:
>
> ```text
> C:\Users\<your-name>\Desktop\TestFolder
> ```
>
> Use the path of the test folder you downloaded / extracted / created
> on your own machine.

The test files inside `<TestFolder>` should be:

```text
notes.txt
script.py
red.png  or  photo.png
report.docx  or  report.txt
```

> If `report.docx` cannot be created on your machine, use `report.txt`
> instead — both work the same way for the demo.

---

## 1. Open AmniGuard

Double-click:

```text
dist\AmniGuard.exe
```

---

## 2. Login

* Username: `admin`
* Password: `admin123`

---

## 3. Choose a clean test folder

* Do **not** monitor the app folder.
* Do **not** monitor the whole Desktop.
* Use **your own** clean test folder (referred to as `<TestFolder>` in
  this guide).

---

## 4. Make sure test files are inside

`<TestFolder>` must already contain these files **before** baseline:

* `notes.txt`
* `script.py`
* `red.png` or `photo.png`
* `report.docx` or `report.txt`

---

## 5. Add watch path

* Click **+ Add Path**
* Select your `<TestFolder>` location.

---

## 6. Create baseline

* Click **Create / Refresh Baseline**
* Wait for the *baseline complete* message.
* **Important:** create the baseline **after** the test files are already
  inside `<TestFolder>`.

---

## 7. Start monitoring

* Click **Start Real-Time Monitoring**

---

## 8. PowerShell test commands

Open PowerShell. In every command below, replace `<TestFolder>` with the
full path to **your own** test folder.

**Modify normal text file:**

```powershell
echo "New line added by test" >> "<TestFolder>\notes.txt"
```

**Modify Python / script file:**

```powershell
echo "print('modified by AmniGuard test')" >> "<TestFolder>\script.py"
```

**Modify report text file:**

```powershell
echo "Report updated during AmniGuard test" >> "<TestFolder>\report.txt"
```

**Create a new file:**

```powershell
echo "new file created" > "<TestFolder>\created_test.txt"
```

**Rename / move a file:**

```powershell
echo "move test" > "<TestFolder>\move_test.txt"
Move-Item "<TestFolder>\move_test.txt" "<TestFolder>\moved_file.txt"
```

**Delete a normal file:**

```powershell
echo "delete test" > "<TestFolder>\delete_test.txt"
Remove-Item "<TestFolder>\delete_test.txt"
```

---

## 9. ExifTool metadata test

If `red.png` (or `photo.png`) exists in your test folder, you can test
metadata modification with ExifTool.

General format:

```powershell
"<path-to-exiftool.exe>" -Artist="John curryf" "<TestFolder>\red.png"
```

> Replace `<path-to-exiftool.exe>` with the full path to your own
> ExifTool install (for example `C:\exiftool\exiftool.exe`), and replace
> `<TestFolder>\red.png` with your own image file path.

---

## 10. What should appear

After each test command above, the app should show:

* Dashboard event row
* Popup notification
* Sound alert
* Event severity
* Event log entry
* Double-click event for details

---

## 11. Generate report

* Click **Generate Forensic Report**
* Choose **PDF**, **TXT**, or **JSON**

---

## 12. Verify audit chain

* Click **Verify Audit Chain**
* It should show **chain intact**
