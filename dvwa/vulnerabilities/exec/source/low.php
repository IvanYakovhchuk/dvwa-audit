<?php

// Fixed V-01 (CWE-78): delegate to unified IPv4 whitelist + shell-less proc_open() + anti-CSRF handler.
require_once __DIR__ . '/safe_ping.php';
