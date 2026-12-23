<?php

/**
 * Shared hardened ping handler for DVWA exec module (fixes V-01, V-02, V-04 / CWE-78, CWE-184, CWE-352).
 *
 * Security controls:
 * 1. Mandatory anti-CSRF token validation on all security levels.
 * 2. Strict IPv4 whitelist validation via filter_var(..., FILTER_VALIDATE_IP, FILTER_FLAG_IPV4).
 * 3. Shell-less execution via proc_open() with an explicit argv array (never invokes /bin/sh).
 * 4. Fixed packet count (-c 4) and timeout (-W 2) plus HTML output escaping.
 */

if( !isset( $html ) ) {
	$html = '';
}

if( isset( $_POST[ 'Submit' ] ) ) {
	$submittedToken = isset( $_POST[ 'user_token' ] ) && is_string( $_POST[ 'user_token' ] ) ? $_POST[ 'user_token' ] : '';
	$sessionToken   = isset( $_SESSION[ 'session_token' ] ) && is_string( $_SESSION[ 'session_token' ] ) ? $_SESSION[ 'session_token' ] : '';
	checkToken( $submittedToken, $sessionToken, 'index.php' );

	$rawTarget   = isset( $_POST[ 'ip' ] ) && is_string( $_POST[ 'ip' ] ) ? trim( $_POST[ 'ip' ] ) : '';
	$validatedIp = filter_var( $rawTarget, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 );
	$ipLong      = ( $validatedIp !== false ) ? ip2long( $validatedIp ) : false;

	if( $ipLong !== false ) {
		// Integer round-trip canonicalization guarantees a pure dotted-quad IPv4 string.
		$canonicalIp = long2ip( (int) $ipLong );
		$command = stristr( php_uname( 's' ), 'Windows NT' )
			? array( 'ping', '-n', '4', $canonicalIp )
			: array( '/bin/ping', '-c', '4', '-W', '2', $canonicalIp );

		$descriptors = array(
			0 => array( 'pipe', 'r' ),
			1 => array( 'pipe', 'w' ),
			2 => array( 'pipe', 'w' ),
		);

		$cmdOutput = '';
		$process   = proc_open( $command, $descriptors, $pipes );
		if( is_resource( $process ) ) {
			fclose( $pipes[0] );
			$stdout = stream_get_contents( $pipes[1] );
			$stderr = stream_get_contents( $pipes[2] );
			fclose( $pipes[1] );
			fclose( $pipes[2] );
			proc_close( $process );

			$cmdOutput = ( is_string( $stdout ) ? $stdout : '' ) . ( is_string( $stderr ) ? $stderr : '' );
		} else {
			$cmdOutput = 'ERROR: Unable to start ping process.';
		}

		$safeOutput = htmlspecialchars( $cmdOutput, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
		$html      .= "<pre>{$safeOutput}</pre>";
	} else {
		$html .= '<pre>ERROR: You have entered an invalid IP.</pre>';
	}
}

generateSessionToken();
