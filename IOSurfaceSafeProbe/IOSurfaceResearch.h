//
//  IOSurfaceResearch.h
//  IOSurfaceSafeProbe
//
//  IOSurface vulnerability research module for iOS 27.
//  Educational security research on user's own device.
//  GPL-3.0-or-later.
//

#import <Foundation/Foundation.h>

typedef void (^ISRLogBlock)(NSString * _Nonnull message);
typedef void (^ISRDoneBlock)(NSDictionary * _Nonnull results);

/// Probe 1: Race condition detector — concurrent create/destroy with ID reuse monitoring.
void iosurface_research_race(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 2: Property corruption scanner — integer overflow, edge-case dimensions, lock/unlock consistency.
void iosurface_research_properties(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 3: Reference count probe — multi-connection lookup and ordered close for refcount imbalances.
void iosurface_research_refcount(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 4: Cross-process sharing probe — creator-destroy while lookup references exist.
void iosurface_research_sharing(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 5: Mach port / IOKit selector scanner — boundary selectors 0–32 on IOSurfaceRoot.
void iosurface_research_mach(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 2: Advanced probes ---

/// Probe 6: Timed race — mach_absolute_time precision UAF window between ID recycle.
void iosurface_research_timed_race(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 7: Pixel buffer leak — write patterns, destroy, check if content persists in recycled surface.
void iosurface_research_buffer_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 8: IOKit connection types — try different owningTask / connection type variants on IOSurfaceRoot.
void iosurface_research_conn_types(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 9: Alloc boundary — dimensions at exact rejection thresholds from Round 1 data.
void iosurface_research_alloc_boundary(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 3: Targeted exploitation vectors ---

/// Probe 10: AGX deep scan — enumerate GPU services, connection types, selector fuzzing on AGX.
void iosurface_research_agx_scan(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 11: Format corruption — create surfaces with invalid formats, render via CoreGraphics.
void iosurface_research_format_render(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 12: Cross-reference attack — share surfaces between connections with conflicting properties.
void iosurface_research_xref_attack(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 4: Deep exploitation vectors ---

/// Probe 13: IOMobileFramebuffer deep scan — selector fuzzing on all 8 connection types.
void iosurface_research_framebuffer(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 14: Format mismatch attack — pass IOSurface buffers to CG with conflicting bitmap info.
void iosurface_research_format_mismatch(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 15: Kernel info leak — extract metadata, seed values, plane info for kernel pointer disclosure.
void iosurface_research_info_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 5: Exploitation primitives ---

/// Probe 16: Heap spray — measure address distribution and grooming success for IOSurface buffers.
void iosurface_research_heap_spray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 17: UAF window — nanosecond-precision timing of ID reuse and residual data detection.
void iosurface_research_uaf_window(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 18: Kernel timing oracle — side-channel timing analysis of IOSurface kernel operations.
void iosurface_research_timing_oracle(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 6: Combined attack chains ---

/// Probe 19: Heap Feng Shui — precise object placement with spray, grooming and cross-boundary probing.
void iosurface_research_feng_shui(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 20: Cache covert channel — build reliable timing oracle from lock/unlock, measure bandwidth.
void iosurface_research_cache_channel(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 21: Confused deputy — pass IOSurface handles through IOKit services, test unvalidated access.
void iosurface_research_confused_deputy(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 7: Deep kernel attack surface ---

/// Probe 22: Property injection — stress kernel property dictionary with oversized/reserved keys.
void iosurface_research_property_inject(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 23: Plane overlap — multi-plane surfaces with overlapping offsets for cross-plane reads.
void iosurface_research_plane_overlap(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 24: Mach port race — port lifecycle attacks, reuse, and 50-thread race condition.
void iosurface_research_port_race(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 8: Exploit confirmed vulnerabilities ---

/// Probe 25: Phantom plane — write to phantom planes in format-mismatched surfaces.
void iosurface_research_phantom_plane(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 26: Global spy — espionage via IOSurfaceIsGlobal cross-lookup and tampering.
void iosurface_research_global_spy(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 27: ID oracle — predictable ID exploitation and stale reference persistence.
void iosurface_research_id_oracle(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 9: CG Overflow exploitation chain ---

/// Probe 28: CG overflow amplifier — maximum overflow, cross-surface read, 16bpc confusion.
void iosurface_research_cg_overflow(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 29: Spray+CG chain — heap spray with CG overflow for cross-surface data harvest.
void iosurface_research_spray_cg_chain(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 30: Global+overflow combo — global surface as overflow target with entropy analysis.
void iosurface_research_global_overflow(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 10: Real exploitation probes ---

/// Probe 31: CG cross-plane read — actual OOB read of plane1 data via CG h=128 within allocSize.
void iosurface_research_cg_crossplane_read(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 32: Mach port surface hijack — transfer surface via mach port, tamper from second ref.
void iosurface_research_mach_hijack(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 33: Global surface TOCTOU — race between lookup and write for time-of-check/time-of-use.
void iosurface_research_global_toctou(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 11: System service TOCTOU attacks ---

/// Probe 34: Compositor TOCTOU — race against backboardd render server via CALayer-backed IOSurface.
void iosurface_research_compositor_race(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 35: System surface sniff — detect system daemon access via use-count and bootstrap enumeration.
void iosurface_research_system_sniff(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 36: Render server corruption — dual-plane surface as compositor input for cross-plane leak.
void iosurface_research_render_corrupt(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 12: Aggressive exploitation chains ---

/// Probe 37: UAF compositor — free surface while compositor still renders it, detect stale access.
void iosurface_research_compositor_uaf(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 38: Kernel metadata harvest — extract all IOSurface properties to find kernel pointer leaks.
void iosurface_research_kernel_harvest(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 39: Full chain — combine mach port hijack + compositor TOCTOU + CG OOB for multi-primitive attack.
void iosurface_research_full_chain(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 13: Real exploit primitives ---

/// Probe 40: UAF realloc — release+reclaim backing memory, write via dangling ref to corrupt new surface.
void iosurface_research_uaf_realloc(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 41: ASLR defeat — collect base addresses from multiple surfaces to compute kernel ASLR slide.
void iosurface_research_aslr_defeat(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 42: Read-write primitive — dangling write + CG OOB read for controlled cross-surface data flow.
void iosurface_research_rw_primitive(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 14: Kernel boundary attacks ---

/// Probe 43: Kalloc zone overlap — free IOSurface backing, spray kernel objects to reclaim, detect overlap.
void iosurface_research_kalloc_overlap(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 44: Property kernel corruption — stress IOSurface property dictionary to corrupt kernel OSDictionary.
void iosurface_research_property_corrupt(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 45: Mach port kernel spray — spray ipc_port objects to reclaim freed IOSurface memory, detect kernel data.
void iosurface_research_port_kernel_spray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 15: Kernel R/W hunt ---

/// Probe 46: Property size confusion — override AllocSize in kernel dict, attempt OOB read beyond real backing.
void iosurface_research_size_confusion(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 47: BytesPerRow overflow — override BytesPerRow in kernel dict, use CG to read with corrupted stride.
void iosurface_research_bpr_overflow(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 48: Mach port property chain — property override + mach port transfer + CG OOB for kernel-adjacent read.
void iosurface_research_port_prop_chain(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 16: Kernel R/W weaponization ---

/// Probe 49: Stride kernel probe — use stride confusion to read kernel-adjacent memory via vm_read at kalloc-zone offsets.
void iosurface_research_stride_kernel(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 50: Cross-surface corruption — stride write to corrupt adjacent surface's OSDictionary properties.
void iosurface_research_xsurf_corrupt(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 51: Fake object forge — stride overflow write to inject fake kernel object patterns in adjacent surface memory.
void iosurface_research_fake_object(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 17: Mach port structure exploitation ---

/// Probe 52: Port structure map — fine-grained OOB dump to map ipc_port layout and identify kernel fields.
void iosurface_research_port_map(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 53: Port field corruption — write to ipc_port fields via stride OOB, verify via mach_port_get_refs.
void iosurface_research_port_corrupt(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 54: Kernel R/W chain — full chain: spray + port locate + kobject read + redirect + arbitrary R/W.
void iosurface_research_krw_chain(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 18: Stable heap grooming ---

/// Probe 55: Mega spray groom — massive heap grooming for reliable port adjacency.
void iosurface_research_mega_spray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 56: Iterative port hunt — repeat spray+scan cycles until port found, then map completely.
void iosurface_research_port_hunt(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 57: Kobject redirect — full kernel R/W via iterative port locate + kobject redirect.
void iosurface_research_kobject_redirect(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 19: Property Dictionary Hijack ---

/// Probe 58: Dict hijack — stride OOB write to corrupt adjacent surface properties via IOSurfaceCopyValue.
void iosurface_research_dict_hijack(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 59: Prop fake — write crafted patterns via stride OOB, check if target surface getters return corrupted values.
void iosurface_research_prop_fake(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 60: Kernel read — find target surface metadata in OOB, corrupt size fields, scan expanded memory for kernel pointers.
void iosurface_research_kernel_read(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 20: Kalloc Zone Reclaim ---

/// Probe 61: Zone spray — spray IOSurface properties into kalloc zones, free/reclaim, detect cross-contamination.
void iosurface_research_zone_spray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 62: Zone reclaim — destroy surface, spray mach OOL data into freed zone, read stale reference.
void iosurface_research_zone_reclaim(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 63: Ptr leak — full chain: zone spray + reclaim + scan for kernel pointer patterns.
void iosurface_research_ptr_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 21: Kalloc Bucket Precision ---

/// Probe 64: Kalloc size sweep — try multiple OOL sizes to find the exact kalloc bucket that overlaps with IOSurface property storage.
void iosurface_research_size_sweep(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 65: Property cross-spray — use IOSurface properties as both victim and spray for guaranteed same-bucket reclaim.
void iosurface_research_prop_spray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 66: ID reuse confusion — destroy surface and create many until same ID is assigned, check for property confusion.
void iosurface_research_id_reuse(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 22: Internal Key Exploitation ---

/// Probe 67: Key enum — enumerate all internal IOSurface keys via IOSurfaceCopyValue.
void iosurface_research_key_enum(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 68: Key override — write controlled values to internal keys, check if surface behavior changes.
void iosurface_research_key_override(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 69: Address redirect — attempt to redirect surface mapping via internal key manipulation.
void iosurface_research_addr_redirect(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 23: IOKit Brute Force ---

/// Probe 70: IOKit brute — massive selector fuzzing on IOSurfaceRootUserClient with crafted inputs.
void iosurface_research_iokit_brute(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 71: Struct overflow — oversized struct inputs to accepting selectors, trigger kernel OOB.
void iosurface_research_struct_overflow(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 72: Race exploit — multi-threaded IOConnectCallMethod + create/destroy TOCTOU race.
void iosurface_research_race_exploit(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 24: GPU/Metal Exploitation ---

/// Probe 73: Metal corrupt — pass IOSurface to Metal as texture, modify stride mid-render for GPU OOB.
void iosurface_research_metal_corrupt(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 74: AGX driver — fuzz selectors on AGXAccelerator/AGXG15P GPU driver, much larger attack surface.
void iosurface_research_agx_driver(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 75: GPU DMA race — race between CPU modifying IOSurface and GPU rendering, exploit DMA window.
void iosurface_research_gpu_dma_race(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 25: Deep Service Exploitation ---

/// Probe 76: IOMobileFramebuffer deep — intensive selector fuzzing on type 4 with crafted structs, output capture, memory mapping.
void iosurface_research_fb_deep(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 77: AppleJPEGDriver exploit — fuzz selectors on all 5 connection types with JPEG markers and IOSurface IDs.
void iosurface_research_jpeg_exploit(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 78: Service chain — pass IOSurface through IOMobileFramebuffer and AppleJPEGDriver, detect cross-service memory corruption.
void iosurface_research_service_chain(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 26: Maximum Aggression ---

/// Probe 79: VM remap attack — mach_vm_remap IOSurface pages, destroy surface, read freed kernel memory.
void iosurface_research_vm_remap(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 80: IOSurfaceAccelerator — find and fuzz hardware blit services for OOB via stride mismatch.
void iosurface_research_surf_accel(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 81: Syscall storm — task_info, mach_make_memory_entry, vm_remap, mach_vm_region for kernel leaks.
void iosurface_research_syscall_storm(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// Round 27: Kernel Primitives Exploitation
/// Probe 82: OOB heap scanner — systematic OOB reads mapping heap layout around IOSurface.
void iosurface_research_oob_scanner(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 83: Remap spray oracle — vm_remap + destroy + spray to read freed IOSurface metadata.
void iosurface_research_remap_spray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 84: Kernel slide calculator — compute KASLR slide from leaked pointers + probe kernel memory.
void iosurface_research_kslide(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// Round 28: Kernel R/W Construction
/// Probe 85: Pointer classifier — categorize 154 leaked kernel ptrs, find IOSurface objects in heap.
void iosurface_research_ptr_classifier(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 86: Stride corruption engine — exploit stride confusion for cross-surface OOB write.
void iosurface_research_stride_corrupt(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 87: Arbitrary read probe — combine all primitives to attempt kernel memory read.
void iosurface_research_arb_read(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// Round 29: Kernel Takeover
/// Probe 88: Vtable spray + confusion — spray IOSurfaces, locate vtables via OOB, attempt overwrite.
void iosurface_research_vtbl_spray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 89: Refcount corruption — find IOSurface header via sentinel, corrupt refcount for controlled UAF.
void iosurface_research_refcount_corrupt(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 90: Pipe kernel R/W — use pipe buffers as kernel heap oracles for read/write primitive.
void iosurface_research_pipe_krw(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// Round 30: Strategy Pivot
/// Probe 91: Mach OOL message spray — controlled kernel heap allocations via OOL descriptors + IOSurface reclaim.
void iosurface_research_ool_spray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 92: IOKit external method fuzzing — call IOSurface user client selectors 0-33 with crafted inputs.
void iosurface_research_ioconn_call(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 93: Task port self-inspection — harvest kernel info via task_info, vm_region, host_info, commpage.
void iosurface_research_task_intro(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 31: Exploit Chain ---

/// Probe 94: Race condition UAF — 4 threads hammering SetValue/GetValue/RemoveValue for kernel UAF.
void iosurface_research_race_uaf(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 95: Physical memory mapping — 100 single-page surfaces, sentinel cross-scan, vm_remap overlap.
void iosurface_research_phys_map(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 96: Full exploit chain — spray+OOB+AllocSize override+kernel scan+vm_remap R/W.
void iosurface_research_exploit_chain(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

// --- Round 32: Bug Hunting ---

/// Probe 97: Property type confusion — set CFData, read as different types, check kernel type coercion bugs.
void iosurface_research_type_confuse(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 98: IOConnectCallStructMethod — struct-based IOKit methods with crafted struct inputs.
void iosurface_research_struct_method(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe 99: Surface lifecycle TOCTOU — race destroy vs lookup to trigger use-after-free on IOSurface object.
void iosurface_research_lifecycle_race(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB3: Stale-page physical alias — memory entry survives CFRelease, R/W recycled pages.
void iosurface_stale_page_alias(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB4: IOSurface notify UAF race (CVE-2026-112477) — SetSurfaceNotify + Create/Release race.
void iosurface_notify_uaf_race(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB5: Kernel object spray via stale-page alias — read kernel data through recycled pages.
void iosurface_kernel_spray_alias(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB6: Controlled corruption via stale-page write — corrupt IOSurface properties for OOB.
void iosurface_controlled_corruption(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB7: Mach OOL message spray into stale alias — kernel kalloc pages via OOL descriptors.
void iosurface_ool_spray_alias(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB8: Notify UAF + stale alias combo — read freed kernel notification object via alias.
void iosurface_notify_uaf_alias(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB9: Pipe buffer spray into stale alias — kernel pipe buffers in recycled pages.
void iosurface_pipe_spray_alias(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB10: Normal surface stale alias — vm_allocate pages may share allocator with kernel objects.
void iosurface_normal_alias_spray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB11: IOSurface property kalloc oracle — spray/free/reclaim kernel heap via SetValue.
void iosurface_property_kalloc_oracle(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB12: Exhaustive kernel info harvest — commpage, task_info, host_info, vm_region.
void iosurface_kernel_info_harvest(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB13: Exception port kernel pointer leak — controlled crash + inspect Mach exception message.
void iosurface_exc_port_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB14: Kernel zone info + voucher spray — direct kernel heap layout via host_zone_info.
void iosurface_zone_voucher_spray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB15: Thread state residue + port space enumeration — kernel pointer residue in registers.
void iosurface_thread_port_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB16: PAC pointer harvest — mass thread scan + diverse syscalls + kernel address map.
void iosurface_pac_harvest(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB17: Kalloc overflow oracle — IOSurface property sizes at kalloc zone boundaries.
void iosurface_kalloc_overflow(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB18: Heap feng shui + type confusion via IOSurface/voucher cross-zone spray.
void iosurface_heap_fengshui(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB19: Kernel pointer oracle — use leaked PAC ptr + IOSurface ID correlation.
void iosurface_kptr_oracle(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB20: IOSurfaceRoot UAF calibration — test async selector 17/18 call shapes.
void iosurface_sysctl_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB21: IOSurfaceRoot UAF trigger — register/deregister/re-register dangling pointer.
void iosurface_pixelbuf_scan(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB22: IOSurfaceRoot UAF exploit — heap spray + dangling pointer dereference.
void iosurface_pipe_primitive(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB23: IOKit driver enumerator — full sandbox attack surface mapping.
void iosurface_iokit_enumerator(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB24: AppleM2ScalerCSCDriver deep fuzz — CVE-2026-43655 UAF variant hunt.
void iosurface_m2scaler_fuzz(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB25: CVE-2026-112611 — CoreGraphics PDF ShadingType 5 OOB write primitive.
void iosurface_cg_oob_write(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB26: CVE-2026-112611 exploit — heap spray + zero-write ISA corruption.
void iosurface_cg_exploit(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB27: Security bypass — zero-write to sandbox/AMFI pointers.
void iosurface_sec_bypass(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB28: Direct strike — zero-write to sandbox profile strings + AMFI entitlements + csops.
void iosurface_direct_strike(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB29: ObjC ISA swizzle — fake class + corrupted ISA -> code exec via objc_msgSend.
void iosurface_isa_swizzle(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB30: GOT redirect — CVE-2026-112611 zero-write GOT entry -> redirect to controlled page.
void iosurface_got_redirect(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB31: Shellcode exec — mmap RW -> write arm64 shellcode -> mprotect RX -> execute.
void iosurface_shellcode_exec(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB32: ROP chain infrastructure — gadgets + PAC + thread_create + fake stack.
void iosurface_jit_exec(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB33: ROP execution via thread_create_running — call signed functions.
void iosurface_rop_exec(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB34: IOSurface kernel memory map + ObjC swizzle exec.
void iosurface_kernel_map(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB35: Syscall redirect via ObjC swizzle + IOSurface kernel probe.
void iosurface_syscall_redirect(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB36: IOSurface kernel R/W primitives — MapMemory64, struct input, property leaks.
void iosurface_kernel_rw(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB37: IOSurfaceRef deep object scan + kernel pointer harvest.
void iosurface_obj_scan(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB38: Kernel info leak vectors + OSSerialize format.
void iosurface_kleak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB39: Exception ports + task_info + mach kobject leak.
void iosurface_exc_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB40: KASLR side-channel + commpage + zone info + memory entry.
void iosurface_kaslr_sidechan(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB40 test (renamed to rule out cache issues).
void iosurface_jb40_test(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB41: IOSurfaceRoot Registry UAF (CVE-2026-112477) — sel17/sel18 state machine + stale-read oracle.
void iosurface_registry_uaf(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB42: UAF Exploit — field mapping, refcnt decrement, output dump, kernel R/W primitives.
void iosurface_registry_uaf_exploit(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Probe JB43: Kernel pointer leak + KASLR defeat via UAF heap spray.
void iosurface_kptr_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB44: Registry selector fuzzing + property confusion + pipe oracle + timing
void iosurface_registry_exploit_v2(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB45: Deep selector exploitation + timing KASLR + callback confusion
void iosurface_deep_selector_exploit(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB46: Multi-threaded race condition UAF exploitation
void iosurface_race_exploit(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB47: Mach port spray + controlled decrement + callback confusion
void iosurface_mach_spray_exploit(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB48: Cross-connection data extraction
void iosurface_xcross_extract(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB49: Advanced UAF data extraction
void iosurface_adv_extract(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB50: Aggressive multi-vector — MapMemory + IOSurface shared mem + OOL port spray + property confusion
void iosurface_aggressive_multivec(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB51: Shared memory kernel oracle — IOSurface property spray + PDF OOB write + UAF combined attack
void iosurface_shmem_kernel_oracle(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB52: Fixed UAF (arbitrary regId) + shared memory oracle + PDF OOB + property confusion
void iosurface_fixed_shmem_oracle(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB53: Single-conn UAF exploit + field mapping + OOL data reclaim + kernel write detection
void iosurface_singleconn_exploit(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB54: Async callback UAF + reverse reclaim + pipe zone ID + conn close cleanup
void iosurface_async_callback_exploit(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB55: Property cross-spray + notif port + input size + conn type sweep
void iosurface_property_crossspray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB56: Zone oracle — use UAF hole as detector, trigger kernel operations, check which fills slot
void iosurface_zone_oracle(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB57: GPT kernel heap leak — CVE-2026-112554 IOStorageFamily partition name over-read
void iosurface_gpt_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB58: DiskImages ObjC discovery + DASession GPT mount + UAF type confusion
void iosurface_aggressive_exploit(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB59: CVE-2026-112554 GPT mount via DIAttachParams — kernel heap leak
void iosurface_gpt_mount(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB60: Sandbox bypass — alternative GPT mount paths (DI1, bootstrap, IOKit, /dev)
void iosurface_sandbox_bypass(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB61: Deep DiskImages class exploration + IORegistry KASLR leak hunt
void iosurface_deep_diskimages(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB62: Direct attach paths — DICommonAttach, RAM disk, DIDeviceHandle, DIBlockDevice
void iosurface_direct_attach(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);


/// JB63: Kernel pointer leak via UAF stale read + IODiskImage deep dive
void iosurface_kernel_ptrleak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB64: Zone reclaim via output buffer capture + multi-spray
void iosurface_ool_spray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB65: KASLR bypass via mach traps, task_info, proc_info, kobject
void iosurface_kaslr_bypass(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB66: Sysctl + VM region + IOKit deep scan + IOSurface property readback
void iosurface_sysctl_vmregion(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB67: UAF temporal read — kernel pointer harvest from freed slot
void iosurface_uaf_kptr_harvest(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB68: UAF harvest v2 — framework surface + serialized plist + multi-conn
void iosurface_uaf_harvest_v2(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB69: IOSurface shared memory + timing side-channel + extended selector scan
void iosurface_shmem_timing(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB70 — UAF reclaim via IOSurface property spray with real surface
void iosurface_uaf_propspray(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB71 — Stale-read KASLR bypass: 512x32-byte groom orphan reclaim (Blu3P1ll technique)
void iosurface_stale_read_kaslr(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB72 — Mach msg async leak: read IOKit async completion messages for kernel pointer disclosure
void iosurface_mach_msg_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB73 — Notification trigger + selector output scan for kernel pointer disclosure
void iosurface_notify_trigger_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB74 — Orphan reclaim + registry properties + memory map for KASLR bypass
void iosurface_orphan_reclaim_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB75 — Concurrent UAF race: dispatch-concurrent deregister+spray with mach_msg groom
void iosurface_concurrent_uaf_race(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB76 — Sandbox escape via siriactionsd XPC bookmark resolution (hotd0g technique)
void iosurface_sandbox_escape_xpc(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB77 — CoreMedia bytestream fd leak via mediaplaybackd XPC (CVE-2026-112706)
void iosurface_coremedia_fd_leak(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB78 — System file exfiltration via CoreMedia fd leak (kernelcache, dyld, system info)
void iosurface_sysfile_exfil(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB79 — Crash report exfiltration + KASLR slide extraction via CoreMedia fd leak
void iosurface_crash_kaslr(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB80 — Blu3Jay74 KASLR bypass: zone defrag + UAF + 512x32-byte groom + stale read
void iosurface_blu3jay_kaslr(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB81 — Same-zone UAF groom: reclaim freed registry entry with other registry entries
void iosurface_samezone_uaf(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB82 — IORegistry tree traversal: scan all IOService properties for kernel pointer leak
void iosurface_ioreg_kptr_scan(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB83 — Multi-vector KASLR: IOConnectMapMemory + sysctl + mach_port_kobject + kernelcache paths
void iosurface_multi_kaslr_probe(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB84 — Advanced KASLR: IOSurface MapMemory + GPU shared memory + fd leak cache
void iosurface_advanced_kaslr(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB85 — KASLR via fd leak cache + vm_region + task_info
void iosurface_kaslr_fdleak_vmregion(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB86 — Aggressive KASLR: timing side-channel + fd leak system files + exception oracle
void iosurface_kaslr_timing_oracle(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB87 — Definitive KASLR: statistical timing + IOSurface kernel timing + mach_msg oracle
void iosurface_kaslr_definitive(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB88 — KASLR census: build identity + full sysctl MIB walk + dirfd enumeration + sandbox_check matrix
void iosurface_kaslr_census(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB89 — KASLR follow-up: sandbox_check filter-13 control + sysctl enumeration by OID
/// + IOServiceOpen re-test + CrashReporter re-enumeration + kern.slide read by OID
void iosurface_kaslr_followup(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB90 — Superficie: calibracion del escaner de punteros de kernel + identidad de la
/// conexion (no del proveedor) + controles de sandbox_check (operacion inventada, barrido
/// de filtros) + meta-nodos sysctl con namelen==2 + control de denegacion de IOServiceOpen
/// + mapa de selectores por desajuste de aridad. Audita los instrumentos de JB88/JB89.
void iosurface_kaslr_surface(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB91 — Recuperacion: escaner de punteros certificado y PUBLICADO (con conteo vivo de
/// bytes examinados) + relectura sin tope de todo lo que JB90 midio y la interfaz tapo
/// + blob de entitlements leido de verdad ante ERANGE + hojas sysctl con su contenido
/// volcado y escaneado + nombre del user client por el IORegistry, sin la familia MIG
/// io_object_t + los dos controles de sandbox_check que faltaban. Riesgo cero: ningun
/// IOConnectCallMethod, ningun AGX/AppleCLCD2, ninguna escritura.
void iosurface_kaslr_recover(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB93 - Bytes: primer vector del proyecto que compara BYTES y no codigos de retorno.
/// Envenena cada bufer de salida antes de cada llamada, barre la TRIPLETA de aridad sobre
/// IOSurfaceRoot tipo 0, repite en el mismo proceso con dos venenos distintos, y compara
/// las firmas contra la corrida anterior. Control positivo FUERA de IOKit (sysctlbyname):
/// certifica el detector, no el canal. Solo lectura: ninguna escritura, ningun set_value,
/// ningun selector asincrono. Un hilo. Compilado arm64, no arm64e.
void iosurface_kaslr_bytes(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB94 - Scaler: doble veneno sobre el UNICO canal del proyecto que ha movido bytes,
/// AppleM2ScalerCSCDriver tipo 0 selector 11. Mide la longitud escrita W por UNION de las
/// mascaras de 0xAA y de 0x55, que es lo que JB93 no pudo hacer: midio solo con 0xAA, asi
/// que su 664 es una COTA INFERIOR y no una longitud. Responde ademas si el contenido es
/// determinista bajo los dos venenos, y barre los selectores 0..31 SIN EL 1 (CVE-2025-43510:
/// user_transform_surface construye un IODMACommand, arranca el hardware y BLOQUEA esperando
/// la interrupcion de fin de DMA). Control positivo FUERA de IOKit (sysctlbyname): certifica
/// el detector, no el canal. Solo lectura: ninguna escritura, ninguna propiedad, ningun
/// selector asincrono, ningun mapeo. Un hilo. Compilado arm64, no arm64e.
void iosurface_scaler_bytes(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB95 - Aridad95: la tabla de despacho de AppleM2ScalerCSCDriver tipo 0 no es un producto de
/// cuatro dimensiones sino la UNION DE CUATRO MALLAS 2-D: cada uno de los cuatro shims de
/// IOUserClient::externalMethod comprueba EXACTAMENTE DOS dimensiones e ignora las otras dos.
/// Mide esa union sobre los 31 selectores de la fila base SIN EL 1 (CVE-2025-43510:
/// user_transform_surface arranca el hardware y BLOQUEA esperando la interrupcion de fin de
/// DMA), y responde a la anomalia viva del proyecto: el selector 0 contesto 0xE00002C7 con
/// forma (0,0,0,0) y 0xE00002C2 con forma (0,0,0,4096).
/// NO EXISTE UN MODO "SOLO ARIDAD": acertar la aridad ES ejecutar el cuerpo del metodo, porque
/// el shim hace func = method->func y despacha. Las 226 primeras celdas llevan inS, inB y outS
/// clavados a cero y por tanto no abren ni un punto de aridad nuevo (las dos familias de
/// comando deciden por (inS,outS) y por (inS,inB), y ninguna consulta outB); de la frontera en
/// adelante, E4, E5a y E3c SI abren aridad y ejecutan cuerpos. La envolvente es un unico sitio
/// de llamada con dieciocho rechazos, cuatro topes por selector, congelacion tras el primer
/// testigo y cursor con fsync antes y despues de cada llamada.
/// Solo lectura en el sentido de IOKit: ninguna IOConnectSetCFProperty, ningun IOConnectMapMemory,
/// ninguna llamada asincrona, ningun mapeo. UN SOLO HILO. Compilado arm64, no arm64e.
void iosurface_scaler_arity(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// JB96 "lectura96": lee la tabla de despacho de AppleM2ScalerCSCDriver en tres cortes que no
/// dependen entre si. T0-T2 discriminan la familia de shim del selector 0 por la aridad que
/// acepta; T3, T5 y T6 miden el escalon de outB de los selectores 0, 5 y 11 y recuperan el
/// escalar del 5; T4 cierra los 28 puntos (k,m) con k+m<=6, inB=0 y outB=0 sobre ocho
/// selectores, y T7 vuelve a tomar las formas decisivas sobre una conexion nueva.
/// 630 celdas planeadas, tope de 660 llamadas, topes de cuerpos por selector 180/105/40/40 y
/// 645 global. Un solo sitio de llamada, un solo hilo, cero escritura: ninguna
/// IOConnectSetCFProperty, ningun IOConnectMapMemory, ninguna llamada asincrona, ningun mapeo.
void iosurface_scaler_lectura(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

/// Stop any running probe.
void iosurface_research_stop(void);
