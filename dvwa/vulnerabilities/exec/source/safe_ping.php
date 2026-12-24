<?php

/**
 * Shared hardened ping handler for DVWA exec module (fixes V-01, V-02, V-04, T-10).
 *
 * Security controls:
 * 1. Mandatory anti-CSRF token validation on all security levels (CWE-352).
 * 2. Strict IPv4 whitelist validation via filter_var(..., FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) (CWE-78, CWE-184).
 * 3. Shell-less execution via proc_open() with an explicit argv array (never invokes /bin/sh).
 * 4. Hard wall-clock process timeout (10 s) via stream_select()/proc_terminate() + fixed -c 4 -W 2 flags (CWE-400).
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

		$cmdOutput  = '';
		$timedOut   = false;
		$timeoutSec = 10.0;
		$process    = proc_open( $command, $descriptors, $pipes );
		if( is_resource( $process ) ) {
			fclose( $pipes[0] );
			stream_set_blocking( $pipes[1], false );
			stream_set_blocking( $pipes[2], false );

			$stdout   = '';
			$stderr   = '';
			$deadline = microtime( true ) + $timeoutSec;

			while( true ) {
				$read = array();
				if( !feof( $pipes[1] ) ) {
					$read[] = $pipes[1];
				}
				if( !feof( $pipes[2] ) ) {
					$read[] = $pipes[2];
				}
				$status    = proc_get_status( $process );
				$remaining = $deadline - microtime( true );
				if( $remaining <= 0.0 && $status['running'] ) {
					proc_terminate( $process, 9 );
					$timedOut = true;
					break;
				}
				if( empty( $read ) ) {
					if( !$status['running'] ) {
						break;
					}
					usleep( 50000 );
					continue;
				}
				$write   = null;
				$except  = null;
				$waitSec = (int) floor( max( 0.0, $remaining ) );
				$waitUs  = (int) ( ( max( 0.0, $remaining ) - $waitSec ) * 1000000 );
				$ready   = @stream_select( $read, $write, $except, $waitSec, $waitUs );
				if( $ready === false ) {
					break;
				}
				foreach( $read as $stream ) {
					$chunk = fread( $stream, 8192 );
					if( is_string( $chunk ) && $chunk !== '' ) {
						if( $stream === $pipes[1] ) {
							$stdout .= $chunk;
						} else {
							$stderr .= $chunk;
						}
					}
				}
			}

			fclose( $pipes[1] );
			fclose( $pipes[2] );
			proc_close( $process );

			$cmdOutput = $timedOut ? 'ERROR: Ping process timed out.' : ( $stdout . $stderr );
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
