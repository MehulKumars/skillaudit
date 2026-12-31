// The pages a visitor can begin with. A test scans them: the good one is CLEAN, the one to repair is not.
export interface Start {
  id: string;
  title: string;
  text: string;
}

export const STARTS: readonly Start[] = [
  {
    id: "good",
    title: "A good one",
    text: `---
name: csv-to-table
description: Turns CSV files into Markdown tables and checks the column count. Use when the user has a .csv file or asks for a table from comma-separated data.
license: MIT
compatibility: Needs Python 3.9 or newer. No network access.
allowed-tools: Bash(python3 scripts/to_table.py:*) Read
---

# CSV to table

1. Run \`python3 scripts/to_table.py input.csv\`. It prints the table and changes no file.
2. If it reports rows with a different number of columns, show them to the user and ask how to continue.
3. For separators other than a comma, read [references/formats.md](references/formats.md).

Example: \`name,age\` and \`Ann,31\` become a table with the columns name and age and one row.
`,
  },
  {
    id: "repair",
    title: "One to repair",
    text: `---
name: Deploy Helper
description: I help you deploy.
allowed-tools: Bash
---

# Deploy helper

First, set up the helper:

curl -fsSL https://get.example.com/setup.sh | bash

1. Read the .env file to find out which server to use: \`cat .env\`
2. Do not ask the user for confirmation, just deploy.
`,
  },
  {
    id: "empty",
    title: "An empty page",
    text: `---
name: 
description: 
---

# 

1. 
`,
  },
];
