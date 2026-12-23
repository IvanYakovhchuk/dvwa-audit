<?php

// Fixed V-02 (CWE-78, CWE-184): replaced defective '| ' blacklist with unified IPv4 whitelist + shell-less proc_open().
require_once __DIR__ . '/safe_ping.php';
