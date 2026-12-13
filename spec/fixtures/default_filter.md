---
layout: default
title: Default filter page
cve_block: |
  CVE-2019-0708
cwe_block: |
  CWE-89
---

full {{ "CVE-2020-8200" | cve }} full
lower {{ "cve-2018-20808" | cve }} lower
number {{ "2000-1206" | cve }} number
invalid {{ "cve-invalid" | cve }} invalid
padded {{ "  CVE-2020-8200  " | cve }} padded
block {{ page.cve_block | cve }} block
padinvalid {{ "  cve-invalid  " | cve }} padinvalid
blank ({{ "   " | cve }}) blank

full {{ "CWE-79" | cwe }} full
lower {{ "cwe-787" | cwe }} lower
number {{ "20" | cwe }} number
invalid {{ "cwe-invalid" | cwe }} invalid
padded {{ "  CWE-79  " | cwe }} padded
block {{ page.cwe_block | cwe }} block
padinvalid {{ "  cwe-invalid  " | cwe }} padinvalid
blank ({{ "   " | cwe }}) blank

full {% divd DIVD-2020-00001 %} full
lower {% divd divd-2020-00002 %} lower
number {% divd 2020-00003 %} number
invalid {% divd divd-invalid %} invalid