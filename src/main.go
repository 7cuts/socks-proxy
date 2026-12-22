package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
)

const (
	methodsBufSize      = 1 + 1 + 255                     // VER + NMETHODS + METHODS
	socks5HeaderMaxSize = (1 + 1 + 1 + 1) + (1 + 255) + 2 // (VER+CMD+RSV+ATYP) + (length+DOMAIN) + PORT
)
const (
	methodNoAuth      = 0x00
	methodGSSAPI      = 0x01
	methodUserPass    = 0x02
	methodUnsupported = 0xFF
)

const (
	cmdConnect      = 0x01
	cmdBind         = 0x02
	cmdUDPAssociate = 0x03
)
const (
	aTypeIPv4   = 0x01
	aTypeDomain = 0x03
	aTypeIPv6   = 0x04
)

const (
	replySucceeded = iota
	replyServerFailure
	replyRuleSetDenied
	replyNetworkUnreachable
	replyHostUnreachable
	replyConnectionRefused
	replyTTLExpired
	replyCommandNotSupported
	replyAddrTypeNotSupported
)

func chooseMethod(cl net.Conn) (version, method byte, err error) {
	buf := make([]byte, methodsBufSize)
	_, err = io.ReadFull(cl, buf[:2]) // VER and NMETHODS
	if err != nil {
		return 0, 0, err
	}
	version = buf[0]

	if buf[0] != 5 {
		return buf[0], 0, fmt.Errorf("Unsupported SOCKS version: %d", buf[0])
	}
	nmethods := buf[1]
	if _, err = io.ReadFull(cl, buf[:nmethods]); err != nil {
		return 0, 0, err
	}
	for m := range nmethods {
		if buf[m] == methodNoAuth {
			return version, buf[m], nil
		}
	}
	return version, methodUnsupported, nil
}

func parseSOCKSHeader(cl net.Conn) (addr string, cmd, aType byte, err error) {
	buf := make([]byte, socks5HeaderMaxSize+30 /* couple of bytes to be sure... */)
	_, err = io.ReadFull(cl, buf[:4])
	if err != nil {
		return "", 0, 0, err
	}
	if buf[0] != 5 {
		return "", 0, 0, fmt.Errorf("unsupported socks version %d", buf[0])
	}

	c := buf[1]
	rsv := buf[2]
	aType = buf[3]

	switch c {
	case cmdBind, cmdConnect, cmdUDPAssociate:
	default:
		return "", aType, aType, fmt.Errorf("Invalid SOCKS command: 0x%02x", buf[1])
	}

	if rsv != 0x00 {
		return "", 0, aType, fmt.Errorf("RSV in SOCKS header should be zero")
	}

	addr, err = readAndParseAddr(cl, buf, 4, aType)

	if err != nil {
		return "", c, aType, err
	}
	return addr, c, aType, nil
}

func readAndParseHost(cl net.Conn, buf []byte, i uint64, aType byte) (string, uint64, error) {
	switch aType {
	case aTypeIPv4:
		if _, err := io.ReadFull(cl, buf[i:i+4]); err != nil {
			return "", 0, err
		}
		return net.IP(buf[i : i+4]).String(), i + 4, nil
	case aTypeIPv6:
		if _, err := io.ReadFull(cl, buf[i:i+16]); err != nil {
			return "", 0, err
		}
		return net.IP(buf[i : i+16]).String(), i + 16, nil
	case aTypeDomain:
		if _, err := io.ReadFull(cl, buf[i:i+1]); err != nil {
			return "", 0, err
		}
		n := uint64(buf[i])
		if n == 0 {
			return "", 0, errors.New("empty domain")
		}

		if _, err := io.ReadFull(cl, buf[i+1:i+1+n]); err != nil {
			return "", 0, err
		}
		return string(buf[i+1 : i+1+n]), i + 1 + n, nil
	default:
		return "", 0, fmt.Errorf("unknown ATYP 0x%02x", aType)
	}
}

func readAndParseAddr(cl net.Conn, buf []byte, i uint64, aType byte) (string, error) {
	host, next, err := readAndParseHost(cl, buf, i, aType)
	if err != nil {
		return "", err
	}
	if _, err := io.ReadFull(cl, buf[next:next+2]); err != nil {
		return "", err
	}
	port := uint16(buf[next])<<8 | uint16(buf[next+1])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// This is such an ugly function... May be someday i'll rewrite it.
func sendSocksReply(cl net.Conn, ver, reply, aType byte, hostPort string) error {
	var host, portStr string
	var err error
	if hostPort == "" {
		portStr = "0"
		switch aType {
		case aTypeIPv4:
			host = net.IPv4zero.String()
		case aTypeIPv6:
			host = net.IPv6zero.String()
		case aTypeDomain:
		default:
			return fmt.Errorf("unknown ATYP: 0x%02x", aType)
		}
	} else {
		host, portStr, err = net.SplitHostPort(hostPort)
		if err != nil {
			return fmt.Errorf("split hostPort %q: %w", hostPort, err)
		}
	}

	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return fmt.Errorf("parse port %q: %w", portStr, err)
	}

	var addr []byte
	switch aType {
	case aTypeIPv4:
		ip := net.ParseIP(host).To4()
		if ip == nil {
			return fmt.Errorf("Invalid IPv4 address: %q", host)
		}
		addr = ip
	case aTypeIPv6:
		ip := net.ParseIP(host).To16()
		if ip == nil {
			return fmt.Errorf("Invalid IPv6 address: %q", host)
		}
		addr = ip // 16 байт
	case aTypeDomain:
		if len(host) > 255 {
			return fmt.Errorf("Domain too long: %d", len(host))
		}
		addr = make([]byte, 1+len(host))
		addr[0] = byte(len(host))
		copy(addr[1:], host)
	default:
		return fmt.Errorf("Unknown address type: 0x%02x", aType)
	}

	buf := make([]byte, 0, 4+len(addr)+2)
	buf = append(buf, ver, reply, 0x00, aType)   // VER, REP, RSV, ATYP
	buf = append(buf, addr...)                   // BND.ADDR
	buf = append(buf, byte(port>>8), byte(port)) // BND.PORT (big-endian)

	_, err = cl.Write(buf)
	return err
}

func establishConnection(cl net.Conn) (*net.TCPConn, error) {
	version, method, err := chooseMethod(cl)
	if err != nil {
		return nil, err
	}
	if version != 5 {
		cl.Write([]byte{version, byte(methodUnsupported)})
		return nil, fmt.Errorf("Unsupported SOCKS version: %d", version)
	}
	if method != methodNoAuth {
		cl.Write([]byte{5, byte(methodUnsupported)})
		return nil, errors.New("Unsupported (not noAuth) method")
	}
	cl.Write([]byte{5, byte(methodNoAuth)})
	addr, cmd, aType, err := parseSOCKSHeader(cl)
	if err != nil {
		return nil, err
	}
	if cmd != cmdConnect {
		err = sendSocksReply(cl, 5, replyCommandNotSupported, aType, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: Failed to reply to client: %s\n", err.Error())
		}
		return nil, fmt.Errorf("TODO: Command 0x%02x is not implemented yet", cmd)
	}

	conn, err := net.Dial("tcp", addr) // TODO: use net.DialTCP
	if err != nil {
		err1 := sendSocksReply(cl, 5, dialErrToReply(err), aType, "")
		if err1 != nil {
			fmt.Fprintf(os.Stderr, "ERROR: Failed to reply to client: %s\n", err1.Error())
		}
		return nil, err
	}

	err = sendSocksReply(cl, 5, replySucceeded, aType,
		conn.LocalAddr().String())
	if err != nil {
		conn.Close()
		return nil, err
	}

	// we created this conn by net.Dial("tcp"). it's ok to cast it
	return conn.(*net.TCPConn), nil
}

func forwardLoop(wg *sync.WaitGroup, from, to *net.TCPConn) {
	_, err := io.Copy(to, from)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to forward data: %s -> %s: %s\n",
			from.RemoteAddr().String(), to.RemoteAddr().String(), err.Error())
	}
	// Let `to` close it's connection. forwardLoop(to->from) will get
	// FIN and will decide to close it's connection with `from`
	to.CloseWrite()
	wg.Done()
}

func dialErrToReply(err error) byte {
	if errno, ok := errors.AsType[syscall.Errno](err); ok {
		switch errno {
		case syscall.ENETUNREACH:
			return replyNetworkUnreachable
		case syscall.EHOSTUNREACH:
			return replyHostUnreachable
		case syscall.ECONNREFUSED:
			return replyConnectionRefused
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return replyTTLExpired
	}
	return replyServerFailure
}

func handleClient(cl *net.TCPConn) {
	defer cl.Close()
	server, err := establishConnection(cl)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: Failed to establish connection: %s.\n", err.Error())
		return
	}
	defer server.Close()
	fmt.Printf("INFO: Connection %s <-> %s established\n",
		cl.RemoteAddr().String(), server.RemoteAddr().String())

	var wg sync.WaitGroup
	wg.Add(2)
	go forwardLoop(&wg, cl, server)
	go forwardLoop(&wg, server, cl)
	wg.Wait()
}

func main() {
	port := "1080"
	ln, err := net.Listen("tcp", ":"+port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: Failed to create listen socket: %s.\n", err.Error())
		os.Exit(1)
	}
	fmt.Println("INFO: SOCKS proxy starts listening on port.", port)

	for {
		cl, err := ln.Accept()
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: Failed to accept new connection: %s.\n", err.Error())
			break
		}
		tcpCl, ok := cl.(*net.TCPConn)
		if !ok {
			fmt.Fprint(os.Stderr, "ERROR: Got not TCP connection.")
			break
		}
		go handleClient(tcpCl)
	}
}
