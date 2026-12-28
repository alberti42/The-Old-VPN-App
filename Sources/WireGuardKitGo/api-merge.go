/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Andrea Alberti. All Rights Reserved.
 */

package main

import "C"

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/apple/merge"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type mergerHandle struct {
	*merge.Merger
	ifName string
}

var mergerHandles = make(map[int32]mergerHandle)

func parseAddrs(s string) (addrs []netip.Addr) {
	for _, field := range strings.Split(s, ",") {
		if addr, err := netip.ParseAddr(strings.TrimSpace(field)); err == nil {
			addrs = append(addrs, addr)
		}
	}
	return
}

// wgMergeOpen lets several tunnels share the tun device tunFd, which has the
// given comma-separated addresses and DNS servers.
//
//export wgMergeOpen
func wgMergeOpen(tunFd int32, addresses, dns *C.char) int32 {
	logger := &device.Logger{Verbosef: CLogger(0).Printf, Errorf: CLogger(1).Printf}
	fd, err := unix.Dup(int(tunFd))
	if err != nil {
		logger.Errorf("Unable to dup tun fd: %v", err)
		return -1
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		logger.Errorf("Unable to set tun fd as non blocking: %v", err)
		unix.Close(fd)
		return -1
	}
	host, err := tun.CreateTUNFromFile(os.NewFile(uintptr(fd), "/dev/tun"), 0)
	if err != nil {
		logger.Errorf("Unable to create new tun device from fd: %v", err)
		unix.Close(fd)
		return -1
	}
	// Nothing else reads the events, and the device waits until they are read.
	go func() {
		for range host.Events() {
		}
	}()
	ifName, err := host.Name()
	if err != nil {
		logger.Errorf("Unable to get tun interface name: %v", err)
	}
	var i int32
	for ; ; i++ {
		if _, exists := mergerHandles[i]; !exists {
			break
		}
	}
	mergerHandles[i] = mergerHandle{merge.New(host, parseAddrs(C.GoString(addresses)), parseAddrs(C.GoString(dns))), ifName}
	return i
}

// wgMergeAdd starts a tunnel on the shared device. The other functions accept
// the handle that it returns, like one from wgTurnOn. Of two tunnels with the
// same allowed IPs, the one with the lower priority number gets the packets.
//
//export wgMergeAdd
func wgMergeAdd(handle int32, name, addresses, dns, matchDomains, settings *C.char, priority int32) int32 {
	merger, ok := mergerHandles[handle]
	if !ok {
		return -1
	}
	config := merge.Config{Name: C.GoString(name), Addresses: parseAddrs(C.GoString(addresses)),
		DNS: parseAddrs(C.GoString(dns)), MatchDomains: strings.Split(C.GoString(matchDomains), ","),
		Priority: int(priority)}
	prefix := "[" + config.Name + "] "
	logger := &device.Logger{
		Verbosef: func(format string, args ...interface{}) { CLogger(0).Printf(prefix+format, args...) },
		Errorf:   func(format string, args ...interface{}) { CLogger(1).Printf(prefix+format, args...) },
	}
	uapi := C.GoString(settings)
	for _, line := range strings.Split(uapi, "\n") {
		if value := strings.TrimPrefix(line, "allowed_ip="); value != line {
			if p, err := netip.ParsePrefix(value); err == nil {
				config.AllowedIPs = append(config.AllowedIPs, p)
			}
		} else if value := strings.TrimPrefix(line, "endpoint="); value != line {
			if ep, err := netip.ParseAddrPort(value); err == nil {
				config.Endpoints = append(config.Endpoints, ep)
			}
		}
	}
	member := merger.Add(config, NewRouteBind(merger.ifName, logger))
	dev := device.NewDevice(member.TUN(), member.Bind(), logger)
	if err := dev.IpcSet(uapi); err != nil {
		logger.Errorf("Unable to set IPC settings: %v", err)
		dev.Close() // also removes the member
		return -1
	}
	if err := dev.Up(); err != nil { // for example, two tunnels with the same ListenPort
		logger.Errorf("Unable to start the device: %v", err)
		dev.Close()
		return -1
	}
	logger.Verbosef("Device started on the shared interface %s", merger.ifName)
	var i int32
	for ; ; i++ {
		if _, exists := tunnelHandles[i]; !exists {
			break
		}
	}
	tunnelHandles[i] = tunnelHandle{dev, logger}
	return i
}

// wgMergeClose closes the shared device. Turn off its tunnels first.
//
//export wgMergeClose
func wgMergeClose(handle int32) {
	if merger, ok := mergerHandles[handle]; ok {
		delete(mergerHandles, handle)
		merger.Close()
	}
}

// wgMergeStats describes the dropped packets and the memory that Go uses.
//
//export wgMergeStats
func wgMergeStats(handle int32) *C.char {
	merger, ok := mergerHandles[handle]
	if !ok {
		return nil
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	s := merger.Stats()
	return C.CString(fmt.Sprintf("dropped: %d without route, %d without address, %d because of a full queue, %d with the source of another tunnel; DNS: %d queries redirected, %d answered, %d dropped; Go memory: %.1f MB in use, %.1f MB from the system",
		s.NoRoute, s.NoAddress, s.QueueFull, s.WrongSource, s.DNSRedirected, s.DNSAnswered, s.DNSDropped, float64(mem.HeapAlloc)/1e6, float64(mem.Sys-mem.HeapReleased)/1e6))
}
