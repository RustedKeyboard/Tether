#![cfg(all(feature = "desktop", windows))]

use std::mem::ManuallyDrop;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use windows::core::Interface;
use windows::Win32::Foundation::{
    E_NOTIMPL, HMODULE, RPC_E_CHANGED_MODE, S_FALSE, S_OK, VARIANT_BOOL,
};
use windows::Win32::Graphics::Direct3D::{
    D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_10_0, D3D_FEATURE_LEVEL_10_1,
    D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1,
};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION,
};
use windows::Win32::Graphics::Dxgi::IDXGIAdapter;
use windows::Win32::Media::MediaFoundation::{
    eAVEncCommonRateControlMode_CBR, eAVEncH264VProfile_Base, eAVEncH264VProfile_ConstrainedBase,
    ICodecAPI, IMFActivate, IMFDXGIDeviceManager, IMFMediaBuffer, IMFMediaEventGenerator,
    IMFMediaType, IMFSample, IMFTransform, MFCreateDXGIDeviceManager, MFCreateMediaType,
    MFCreateMemoryBuffer, MFCreateSample, MFShutdown, MFStartup, MFTEnumEx,
    MFVideoFormat_H264, MFVideoFormat_NV12, MFVideoInterlace_Progressive, METransformHaveOutput,
    METransformNeedInput, MFSampleExtension_CleanPoint, MFT_CATEGORY_VIDEO_ENCODER,
    MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER, MFT_FRIENDLY_NAME_Attribute,
    MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
    MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES,
    MFT_OUTPUT_STREAM_PROVIDES_SAMPLES, MFT_REGISTER_TYPE_INFO, MF_E_NO_EVENTS_AVAILABLE,
    MF_E_TRANSFORM_NEED_MORE_INPUT, MF_E_TRANSFORM_STREAM_CHANGE, MF_EVENT_FLAG_NO_WAIT,
    MF_MT_AVG_BITRATE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE,
    MF_MT_MAJOR_TYPE, MF_MT_MPEG2_PROFILE, MF_MT_MPEG_SEQUENCE_HEADER, MF_MT_SUBTYPE,
    MF_SA_D3D11_AWARE, MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK, MF_VERSION,
    MFMediaType_Video, MFSTARTUP_NOSOCKET, CODECAPI_AVEncCommonMeanBitRate,
    CODECAPI_AVEncCommonRateControlMode, CODECAPI_AVEncH264CABACEnable,
    CODECAPI_AVEncMPVDefaultBPictureCount, CODECAPI_AVEncVideoForceKeyFrame,
    CODECAPI_AVLowLatencyMode,
};
use windows::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_MULTITHREADED,
};
use windows::Win32::System::Variant::{
    VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_BOOL, VT_UI4,
};

use crate::desktop::{h264_target_bitrate_bps, PixelFormat};

const ASYNC_WAIT_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_BUFFERED_WITHOUT_OUTPUT: usize = 4;

/// RAII guard for COM + Media Foundation initialization on the capture thread.
/// Always stored as the **last field** of `MfH264Encoder` so Rust drops all COM/MF/D3D11
/// interfaces before calling `MFShutdown()` and `CoUninitialize()`.
struct ComMfGuard {
    should_uninit_com: bool,
}

impl ComMfGuard {
    fn new() -> Result<Self, String> {
        let should_uninit_com = unsafe {
            let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
            if hr == S_OK || hr == S_FALSE {
                true
            } else if hr == RPC_E_CHANGED_MODE {
                false
            } else {
                return Err(format!("CoInitializeEx failed: {:?}", hr));
            }
        };

        if let Err(e) = unsafe { MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET) } {
            if should_uninit_com {
                unsafe { CoUninitialize() };
            }
            return Err(format!("MFStartup failed: {}", e));
        }

        Ok(Self { should_uninit_com })
    }
}

impl Drop for ComMfGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = MFShutdown();
            if self.should_uninit_com {
                CoUninitialize();
            }
        }
    }
}

#[inline]
fn pack_u32_pair(hi: u32, lo: u32) -> u64 {
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
fn variant_bool(val: bool) -> VARIANT {
    let mut v: VARIANT = unsafe { std::mem::zeroed() };
    v.Anonymous = VARIANT_0 {
        Anonymous: ManuallyDrop::new(VARIANT_0_0 {
            vt: VT_BOOL,
            wReserved1: 0,
            wReserved2: 0,
            wReserved3: 0,
            Anonymous: VARIANT_0_0_0 {
                boolVal: VARIANT_BOOL(if val { -1 } else { 0 }),
            },
        }),
    };
    v
}

#[inline]
fn variant_u32(val: u32) -> VARIANT {
    let mut v: VARIANT = unsafe { std::mem::zeroed() };
    v.Anonymous = VARIANT_0 {
        Anonymous: ManuallyDrop::new(VARIANT_0_0 {
            vt: VT_UI4,
            wReserved1: 0,
            wReserved2: 0,
            wReserved3: 0,
            Anonymous: VARIANT_0_0_0 { ulVal: val },
        }),
    };
    v
}

pub struct MfH264Encoder {
    mft: IMFTransform,
    event_gen: Option<IMFMediaEventGenerator>,
    codec_api: Option<ICodecAPI>,
    _dxgi_mgr: Option<IMFDXGIDeviceManager>,
    _d3d_ctx: Option<ID3D11DeviceContext>,
    _d3d_device: Option<ID3D11Device>,
    input_stream_id: u32,
    output_stream_id: u32,
    mft_provides_output: bool,
    min_output_buf_size: usize,
    width: usize,
    height: usize,
    fps: u8,
    friendly_name: String,
    nv12_buf: Vec<u8>,
    scratch_out: Vec<u8>,
    cached_sps_pps: Vec<u8>,
    pending_need_input: usize,
    buffered_without_output: usize,
    // Must stay LAST so COM/MF/D3D11 interfaces drop before MFShutdown/CoUninitialize.
    _com_mf: ComMfGuard,
}

impl MfH264Encoder {
    pub fn new(width: u32, height: u32, quality: u8, fps: u8) -> Result<Self, String> {
        if width < 16 || height < 16 || (width & 1) != 0 || (height & 1) != 0 {
            return Err(format!(
                "Invalid H.264 dimensions {}x{} (must be even and >= 16)",
                width, height
            ));
        }

        let com_mf = ComMfGuard::new()?;
        let activates = enumerate_hw_h264_activates()?;
        if activates.is_empty() {
            return Err("No hardware H.264 Media Foundation encoders found".to_string());
        }

        let mut last_err = String::from("No hardware H.264 encoder could be initialized");
        for activate in &activates {
            let name = read_friendly_name(activate);
            match try_init_mft(activate, &name, width, height, quality, fps) {
                Ok(init) => {
                    return Ok(Self {
                        mft: init.mft,
                        event_gen: init.event_gen,
                        codec_api: init.codec_api,
                        _dxgi_mgr: init.dxgi_mgr,
                        _d3d_ctx: init.d3d_ctx,
                        _d3d_device: init.d3d_device,
                        input_stream_id: init.input_stream_id,
                        output_stream_id: init.output_stream_id,
                        mft_provides_output: init.mft_provides_output,
                        min_output_buf_size: init.min_output_buf_size,
                        width: width as usize,
                        height: height as usize,
                        fps: fps.clamp(2, 60),
                        friendly_name: name,
                        nv12_buf: Vec::with_capacity((width as usize) * (height as usize) * 3 / 2),
                        scratch_out: Vec::with_capacity(64 * 1024),
                        cached_sps_pps: init.cached_sps_pps,
                        pending_need_input: 0,
                        buffered_without_output: 0,
                        _com_mf: com_mf,
                    });
                }
                Err(e) => {
                    last_err = format!("{}: {}", name, e);
                }
            }
        }

        Err(last_err)
    }

    pub fn friendly_name(&self) -> &str {
        &self.friendly_name
    }

    /// Encodes one BGRA or RGBA frame into Annex-B H.264 bytes appended to `out_nal`.
    /// Returns:
    /// - `Ok(Some(is_keyframe))` when a frame was produced in `out_nal`.
    /// - `Ok(None)` when a pipelined driver accepted input and requested another frame first.
    /// - `Err(reason)` on fatal MFT or timeout error (caller should fall back to OpenH264).
    pub fn encode_frame(
        &mut self,
        pixels: &[u8],
        pix_fmt: PixelFormat,
        timestamp_ms: u64,
        force_keyframe: bool,
        out_nal: &mut Vec<u8>,
    ) -> Result<Option<bool>, String> {
        let expected = self.width * self.height * 4;
        if pixels.len() < expected {
            return Err(format!(
                "Pixel buffer too small: got {}, need {}",
                pixels.len(),
                expected
            ));
        }

        convert_rgbx_to_nv12(pixels, self.width, self.height, pix_fmt, &mut self.nv12_buf);

        if force_keyframe {
            if let Some(ref api) = self.codec_api {
                let v = variant_u32(1);
                unsafe {
                    let _ = api.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &v);
                }
            }
        }

        let sample = create_input_sample(
            &self.nv12_buf,
            (timestamp_ms as i64).saturating_mul(10_000),
            10_000_000 / (self.fps.max(1) as i64),
        )?;

        if self.event_gen.is_some() {
            self.encode_async(&sample, out_nal)
        } else {
            self.encode_sync(&sample, out_nal)
        }
    }

    fn encode_async(
        &mut self,
        sample: &IMFSample,
        out_nal: &mut Vec<u8>,
    ) -> Result<Option<bool>, String> {
        if self.pending_need_input == 0 {
            let deadline = Instant::now() + ASYNC_WAIT_TIMEOUT;
            loop {
                let ev_res = unsafe {
                    self.event_gen
                        .as_ref()
                        .unwrap()
                        .GetEvent(MF_EVENT_FLAG_NO_WAIT)
                };
                match ev_res {
                    Ok(ev) => {
                        let ev_type = unsafe { ev.GetType() }.map_err(|e| format!("IMFMediaEvent::GetType: {}", e))?;
                        if ev_type == METransformNeedInput.0 as u32 {
                            break;
                        }
                        if ev_type == METransformHaveOutput.0 as u32 {
                            // Drain stale output before feeding new input.
                            let _ = self.pull_output_sample(None);
                        }
                    }
                    Err(e) if e.code() == MF_E_NO_EVENTS_AVAILABLE => {
                        if Instant::now() >= deadline {
                            return Err("Async MFT timed out waiting for METransformNeedInput".to_string());
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => {
                        return Err(format!("Async MFT GetEvent(NeedInput) failed: {}", e));
                    }
                }
            }
        } else {
            self.pending_need_input -= 1;
        }

        unsafe { self.mft.ProcessInput(self.input_stream_id, sample, 0) }
            .map_err(|e| format!("Async MFT ProcessInput failed: {}", e))?;

        let deadline = Instant::now() + ASYNC_WAIT_TIMEOUT;
        loop {
            let ev_res = unsafe {
                self.event_gen
                    .as_ref()
                    .unwrap()
                    .GetEvent(MF_EVENT_FLAG_NO_WAIT)
            };
            match ev_res {
                Ok(ev) => {
                    let ev_type = unsafe { ev.GetType() }.map_err(|e| format!("IMFMediaEvent::GetType: {}", e))?;
                    if ev_type == METransformHaveOutput.0 as u32 {
                        let is_key = self.pull_output_sample(Some(out_nal))?;
                        self.buffered_without_output = 0;
                        return Ok(Some(is_key));
                    }
                    if ev_type == METransformNeedInput.0 as u32 {
                        self.pending_need_input += 1;
                        self.buffered_without_output += 1;
                        if self.buffered_without_output <= MAX_BUFFERED_WITHOUT_OUTPUT {
                            return Ok(None);
                        }
                        return Err(format!(
                            "Async MFT buffered {} frames without producing output",
                            self.buffered_without_output
                        ));
                    }
                }
                Err(e) if e.code() == MF_E_NO_EVENTS_AVAILABLE => {
                    if Instant::now() >= deadline {
                        return Err("Async MFT timed out waiting for METransformHaveOutput".to_string());
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                Err(e) => {
                    return Err(format!("Async MFT GetEvent(HaveOutput) failed: {}", e));
                }
            }
        }
    }

    fn encode_sync(
        &mut self,
        sample: &IMFSample,
        out_nal: &mut Vec<u8>,
    ) -> Result<Option<bool>, String> {
        unsafe { self.mft.ProcessInput(self.input_stream_id, sample, 0) }
            .map_err(|e| format!("Sync MFT ProcessInput failed: {}", e))?;

        match self.pull_output_sample_raw(Some(out_nal)) {
            Ok(is_key) => {
                self.buffered_without_output = 0;
                Ok(Some(is_key))
            }
            Err(PullError::NeedMoreInput) => {
                self.buffered_without_output += 1;
                if self.buffered_without_output <= MAX_BUFFERED_WITHOUT_OUTPUT {
                    Ok(None)
                } else {
                    Err(format!(
                        "Sync MFT requested input for {} consecutive frames without output",
                        self.buffered_without_output
                    ))
                }
            }
            Err(PullError::Fatal(msg)) => Err(msg),
        }
    }

    fn pull_output_sample(&mut self, out_nal: Option<&mut Vec<u8>>) -> Result<bool, String> {
        match self.pull_output_sample_raw(out_nal) {
            Ok(is_key) => Ok(is_key),
            Err(PullError::NeedMoreInput) => {
                Err("MFT returned MF_E_TRANSFORM_NEED_MORE_INPUT after METransformHaveOutput".to_string())
            }
            Err(PullError::Fatal(msg)) => Err(msg),
        }
    }

    fn pull_output_sample_raw(
        &mut self,
        mut out_nal: Option<&mut Vec<u8>>,
    ) -> Result<bool, PullError> {
        for attempt in 0..2 {
            let prealloc_sample = if self.mft_provides_output {
                None
            } else {
                Some(create_output_sample(self.min_output_buf_size).map_err(PullError::Fatal)?)
            };

            let mut out_buf = [MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: self.output_stream_id,
                pSample: ManuallyDrop::new(prealloc_sample),
                dwStatus: 0,
                pEvents: ManuallyDrop::new(None),
            }];
            let mut status: u32 = 0;
            let res = unsafe { self.mft.ProcessOutput(0, &mut out_buf, &mut status) };

            // Always take ownership of ManuallyDrop COM pointers so refcounts never leak.
            let sample_opt = unsafe { ManuallyDrop::take(&mut out_buf[0].pSample) };
            let _events_opt = unsafe { ManuallyDrop::take(&mut out_buf[0].pEvents) };

            match res {
                Ok(()) => {
                    let Some(sample) = sample_opt else {
                        return Ok(false);
                    };
                    let Some(dst) = out_nal.as_deref_mut() else {
                        return Ok(false);
                    };
                    return read_output_sample(
                        &sample,
                        &mut self.scratch_out,
                        &mut self.cached_sps_pps,
                        dst,
                    )
                    .map_err(PullError::Fatal);
                }
                Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE && attempt == 0 => {
                    self.renegotiate_output_type().map_err(PullError::Fatal)?;
                }
                Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => {
                    return Err(PullError::NeedMoreInput);
                }
                Err(e) => {
                    return Err(PullError::Fatal(format!("MFT ProcessOutput failed: {}", e)));
                }
            }
        }
        Err(PullError::Fatal(
            "MFT ProcessOutput kept returning MF_E_TRANSFORM_STREAM_CHANGE".to_string(),
        ))
    }

    fn renegotiate_output_type(&mut self) -> Result<(), String> {
        let new_type = unsafe { self.mft.GetOutputAvailableType(self.output_stream_id, 0) }
            .map_err(|e| format!("GetOutputAvailableType failed: {}", e))?;
        unsafe { self.mft.SetOutputType(self.output_stream_id, &new_type, 0) }
            .map_err(|e| format!("SetOutputType after stream change failed: {}", e))?;
        let info = unsafe { self.mft.GetOutputStreamInfo(self.output_stream_id) }
            .map_err(|e| format!("GetOutputStreamInfo after stream change failed: {}", e))?;
        self.mft_provides_output = (info.dwFlags
            & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0)
                as u32)
            != 0;
        self.min_output_buf_size = (info.cbSize as usize).max(self.width * self.height);
        if let Ok(cur_type) = unsafe { self.mft.GetOutputCurrentType(self.output_stream_id) } {
            try_seed_sps_pps_from_media_type(&cur_type, &mut self.cached_sps_pps);
        }
        Ok(())
    }
}

enum PullError {
    NeedMoreInput,
    Fatal(String),
}

struct InitResult {
    mft: IMFTransform,
    event_gen: Option<IMFMediaEventGenerator>,
    codec_api: Option<ICodecAPI>,
    dxgi_mgr: Option<IMFDXGIDeviceManager>,
    d3d_ctx: Option<ID3D11DeviceContext>,
    d3d_device: Option<ID3D11Device>,
    input_stream_id: u32,
    output_stream_id: u32,
    mft_provides_output: bool,
    min_output_buf_size: usize,
    cached_sps_pps: Vec<u8>,
}

fn enumerate_hw_h264_activates() -> Result<Vec<IMFActivate>, String> {
    let out_info = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: MFVideoFormat_H264,
    };
    let mut ptrs: *mut Option<IMFActivate> = ptr::null_mut();
    let mut count: u32 = 0;

    unsafe {
        MFTEnumEx(
            MFT_CATEGORY_VIDEO_ENCODER,
            MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
            None,
            Some(&out_info),
            &mut ptrs,
            &mut count,
        )
    }
    .map_err(|e| format!("MFTEnumEx failed: {}", e))?;

    let mut out = Vec::with_capacity(count as usize);
    if !ptrs.is_null() {
        for i in 0..(count as usize) {
            let item = unsafe { ptr::read(ptrs.add(i)) };
            if let Some(act) = item {
                out.push(act);
            }
        }
        unsafe { CoTaskMemFree(Some(ptrs as *const _)) };
    }
    Ok(out)
}

fn read_friendly_name(activate: &IMFActivate) -> String {
    let Ok(len) = (unsafe { activate.GetStringLength(&MFT_FRIENDLY_NAME_Attribute) }) else {
        return "Hardware H.264 MFT".to_string();
    };
    if len == 0 || len > 512 {
        return "Hardware H.264 MFT".to_string();
    }
    let mut buf = vec![0u16; (len as usize) + 1];
    let mut written: u32 = 0;
    if unsafe { activate.GetString(&MFT_FRIENDLY_NAME_Attribute, &mut buf, Some(&mut written)) }
        .is_ok()
    {
        let end = buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(written as usize)
            .min(buf.len());
        let name = String::from_utf16_lossy(&buf[..end]).trim().to_string();
        if !name.is_empty() {
            return name;
        }
    }
    "Hardware H.264 MFT".to_string()
}

fn try_init_mft(
    activate: &IMFActivate,
    name: &str,
    width: u32,
    height: u32,
    quality: u8,
    fps: u8,
) -> Result<InitResult, String> {
    let mft: IMFTransform = unsafe { activate.ActivateObject() }
        .map_err(|e| format!("ActivateObject failed: {}", e))?;

    let mut event_gen: Option<IMFMediaEventGenerator> = None;
    let mut dxgi_mgr: Option<IMFDXGIDeviceManager> = None;
    let mut d3d_ctx: Option<ID3D11DeviceContext> = None;
    let mut d3d_device: Option<ID3D11Device> = None;

    if let Ok(attrs) = unsafe { mft.GetAttributes() } {
        let is_async = unsafe { attrs.GetUINT32(&MF_TRANSFORM_ASYNC) }.unwrap_or(0) != 0;
        if is_async {
            unsafe { attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1) }
                .map_err(|e| format!("MF_TRANSFORM_ASYNC_UNLOCK failed: {}", e))?;
            event_gen = Some(
                mft.cast::<IMFMediaEventGenerator>()
                    .map_err(|e| format!("Query IMFMediaEventGenerator failed: {}", e))?,
            );
        }

        let d3d11_aware = unsafe { attrs.GetUINT32(&MF_SA_D3D11_AWARE) }.unwrap_or(0) != 0;
        if d3d11_aware {
            match create_d3d11_device_manager() {
                Ok((dev, ctx, mgr)) => {
                    let msg_res = unsafe {
                        mft.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, mgr.as_raw() as usize)
                    };
                    if msg_res.is_ok() {
                        d3d_device = Some(dev);
                        d3d_ctx = Some(ctx);
                        dxgi_mgr = Some(mgr);
                    }
                }
                Err(e) => {
                    eprintln!(
                        "[desktop] D3D11 device manager init failed for {} ({}); continuing without DXGI manager",
                        name, e
                    );
                }
            }
        }
    }

    let (mut in_id, mut out_id) = (0u32, 0u32);
    let mut ins = [0u32; 1];
    let mut outs = [0u32; 1];
    match unsafe { mft.GetStreamIDs(&mut ins, &mut outs) } {
        Ok(()) => {
            in_id = ins[0];
            out_id = outs[0];
        }
        Err(e) if e.code() == E_NOTIMPL => {}
        Err(_) => {}
    }

    let bitrate_bps = h264_target_bitrate_bps(quality);
    let fps_clamped = fps.clamp(2, 60) as u32;

    // Best-effort low-latency CodecAPI configuration.
    let codec_api = mft.cast::<ICodecAPI>().ok();
    if let Some(ref api) = codec_api {
        unsafe {
            let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &variant_bool(true));
            let _ = api.SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &variant_u32(0));
            let _ = api.SetValue(
                &CODECAPI_AVEncCommonRateControlMode,
                &variant_u32(eAVEncCommonRateControlMode_CBR.0 as u32),
            );
            let _ = api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &variant_u32(bitrate_bps));
            let _ = api.SetValue(&CODECAPI_AVEncH264CABACEnable, &variant_bool(false));
        }
    }

    // Configure Output Media Type (H.264 Annex-B).
    configure_output_type(&mft, out_id, width, height, fps_clamped, bitrate_bps)?;

    // Configure Input Media Type (NV12).
    configure_input_type(&mft, in_id, width, height, fps_clamped)?;

    unsafe {
        let _ = mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
        let _ = mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
    }

    let out_info = unsafe { mft.GetOutputStreamInfo(out_id) }
        .map_err(|e| format!("GetOutputStreamInfo failed: {}", e))?;
    let mft_provides_output = (out_info.dwFlags
        & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0) as u32)
        != 0;
    let min_output_buf_size = (out_info.cbSize as usize).max((width as usize) * (height as usize));

    let mut cached_sps_pps = Vec::new();
    if let Ok(cur_type) = unsafe { mft.GetOutputCurrentType(out_id) } {
        try_seed_sps_pps_from_media_type(&cur_type, &mut cached_sps_pps);
    }

    Ok(InitResult {
        mft,
        event_gen,
        codec_api,
        dxgi_mgr,
        d3d_ctx,
        d3d_device,
        input_stream_id: in_id,
        output_stream_id: out_id,
        mft_provides_output,
        min_output_buf_size,
        cached_sps_pps,
    })
}

fn create_d3d11_device_manager(
) -> Result<(ID3D11Device, ID3D11DeviceContext, IMFDXGIDeviceManager), String> {
    let levels = [
        D3D_FEATURE_LEVEL_11_1,
        D3D_FEATURE_LEVEL_11_0,
        D3D_FEATURE_LEVEL_10_1,
        D3D_FEATURE_LEVEL_10_0,
    ];
    let mut device: Option<ID3D11Device> = None;
    let mut ctx: Option<ID3D11DeviceContext> = None;
    unsafe {
        D3D11CreateDevice(
            None::<&IDXGIAdapter>,
            D3D_DRIVER_TYPE_HARDWARE,
            HMODULE::default(),
            D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            Some(&levels),
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            Some(&mut ctx),
        )
    }
    .map_err(|e| format!("D3D11CreateDevice failed: {}", e))?;

    let dev = device.ok_or_else(|| "D3D11CreateDevice returned null device".to_string())?;
    let context = ctx.ok_or_else(|| "D3D11CreateDevice returned null context".to_string())?;

    if let Ok(mt) = dev.cast::<ID3D11Multithread>() {
        unsafe {
            let _ = mt.SetMultithreadProtected(true);
        }
    }

    let mut reset_token: u32 = 0;
    let mut mgr_opt: Option<IMFDXGIDeviceManager> = None;
    unsafe { MFCreateDXGIDeviceManager(&mut reset_token, &mut mgr_opt) }
        .map_err(|e| format!("MFCreateDXGIDeviceManager failed: {}", e))?;
    let mgr =
        mgr_opt.ok_or_else(|| "MFCreateDXGIDeviceManager returned null manager".to_string())?;

    unsafe { mgr.ResetDevice(&dev, reset_token) }
        .map_err(|e| format!("IMFDXGIDeviceManager::ResetDevice failed: {}", e))?;

    Ok((dev, context, mgr))
}

fn configure_output_type(
    mft: &IMFTransform,
    out_id: u32,
    width: u32,
    height: u32,
    fps: u32,
    bitrate_bps: u32,
) -> Result<(), String> {
    let profiles = [
        Some(eAVEncH264VProfile_ConstrainedBase.0 as u32),
        Some(eAVEncH264VProfile_Base.0 as u32),
        None,
    ];
    let mut last_err = String::from("SetOutputType failed");
    for profile in profiles {
        let out_type: IMFMediaType = unsafe { MFCreateMediaType() }
            .map_err(|e| format!("MFCreateMediaType(output) failed: {}", e))?;
        unsafe {
            out_type
                .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .map_err(|e| format!("SetGUID(major) failed: {}", e))?;
            out_type
                .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)
                .map_err(|e| format!("SetGUID(subtype H264) failed: {}", e))?;
            out_type
                .SetUINT32(&MF_MT_AVG_BITRATE, bitrate_bps)
                .map_err(|e| format!("SetUINT32(bitrate) failed: {}", e))?;
            out_type
                .SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
                .map_err(|e| format!("SetUINT32(interlace) failed: {}", e))?;
            out_type
                .SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(width, height))
                .map_err(|e| format!("SetUINT64(frame_size) failed: {}", e))?;
            out_type
                .SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(fps, 1))
                .map_err(|e| format!("SetUINT64(frame_rate) failed: {}", e))?;
            if let Some(p) = profile {
                let _ = out_type.SetUINT32(&MF_MT_MPEG2_PROFILE, p);
            }
        }
        match unsafe { mft.SetOutputType(out_id, &out_type, 0) } {
            Ok(()) => return Ok(()),
            Err(e) => last_err = format!("SetOutputType(profile={:?}) failed: {}", profile, e),
        }
    }
    Err(last_err)
}

fn configure_input_type(
    mft: &IMFTransform,
    in_id: u32,
    width: u32,
    height: u32,
    fps: u32,
) -> Result<(), String> {
    let mut chosen: Option<IMFMediaType> = None;
    let mut idx = 0u32;
    while let Ok(candidate) = unsafe { mft.GetInputAvailableType(in_id, idx) } {
        if let Ok(sub) = unsafe { candidate.GetGUID(&MF_MT_SUBTYPE) } {
            if sub == MFVideoFormat_NV12 {
                chosen = Some(candidate);
                break;
            }
        }
        idx += 1;
        if idx > 64 {
            break;
        }
    }

    let in_type = match chosen {
        Some(t) => t,
        None => unsafe { MFCreateMediaType() }
            .map_err(|e| format!("MFCreateMediaType(input) failed: {}", e))?,
    };

    unsafe {
        in_type
            .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
            .map_err(|e| format!("Input SetGUID(major) failed: {}", e))?;
        in_type
            .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)
            .map_err(|e| format!("Input SetGUID(subtype NV12) failed: {}", e))?;
        in_type
            .SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(width, height))
            .map_err(|e| format!("Input SetUINT64(frame_size) failed: {}", e))?;
        in_type
            .SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(fps, 1))
            .map_err(|e| format!("Input SetUINT64(frame_rate) failed: {}", e))?;
        in_type
            .SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
            .map_err(|e| format!("Input SetUINT32(interlace) failed: {}", e))?;
        mft.SetInputType(in_id, &in_type, 0)
            .map_err(|e| format!("SetInputType(NV12) failed: {}", e))?;
    }
    Ok(())
}

fn create_input_sample(
    nv12_bytes: &[u8],
    timestamp_100ns: i64,
    duration_100ns: i64,
) -> Result<IMFSample, String> {
    let buffer: IMFMediaBuffer = unsafe { MFCreateMemoryBuffer(nv12_bytes.len() as u32) }
        .map_err(|e| format!("MFCreateMemoryBuffer(input) failed: {}", e))?;
    unsafe {
        let mut dst_ptr: *mut u8 = ptr::null_mut();
        buffer
            .Lock(&mut dst_ptr, None, None)
            .map_err(|e| format!("Input buffer Lock failed: {}", e))?;
        ptr::copy_nonoverlapping(nv12_bytes.as_ptr(), dst_ptr, nv12_bytes.len());
        let unlock_res = buffer.Unlock();
        if let Err(e) = unlock_res {
            return Err(format!("Input buffer Unlock failed: {}", e));
        }
        buffer
            .SetCurrentLength(nv12_bytes.len() as u32)
            .map_err(|e| format!("Input SetCurrentLength failed: {}", e))?;

        let sample: IMFSample =
            MFCreateSample().map_err(|e| format!("MFCreateSample(input) failed: {}", e))?;
        sample
            .AddBuffer(&buffer)
            .map_err(|e| format!("Input AddBuffer failed: {}", e))?;
        let _ = sample.SetSampleTime(timestamp_100ns);
        let _ = sample.SetSampleDuration(duration_100ns);
        Ok(sample)
    }
}

fn create_output_sample(min_size: usize) -> Result<IMFSample, String> {
    let buffer: IMFMediaBuffer = unsafe { MFCreateMemoryBuffer(min_size as u32) }
        .map_err(|e| format!("MFCreateMemoryBuffer(output) failed: {}", e))?;
    let sample: IMFSample =
        unsafe { MFCreateSample() }.map_err(|e| format!("MFCreateSample(output) failed: {}", e))?;
    unsafe { sample.AddBuffer(&buffer) }
        .map_err(|e| format!("Output AddBuffer failed: {}", e))?;
    Ok(sample)
}

fn read_output_sample(
    sample: &IMFSample,
    scratch: &mut Vec<u8>,
    cached_sps_pps: &mut Vec<u8>,
    out_nal: &mut Vec<u8>,
) -> Result<bool, String> {
    let clean_point = unsafe { sample.GetUINT32(&MFSampleExtension_CleanPoint) }.unwrap_or(0) != 0;
    let buf: IMFMediaBuffer = unsafe { sample.ConvertToContiguousBuffer() }
        .map_err(|e| format!("ConvertToContiguousBuffer failed: {}", e))?;

    scratch.clear();
    unsafe {
        let mut src_ptr: *mut u8 = ptr::null_mut();
        let mut max_len: u32 = 0;
        let mut cur_len: u32 = 0;
        buf.Lock(&mut src_ptr, Some(&mut max_len), Some(&mut cur_len))
            .map_err(|e| format!("Output buffer Lock failed: {}", e))?;
        if !src_ptr.is_null() && cur_len > 0 {
            let slice = std::slice::from_raw_parts(src_ptr, cur_len as usize);
            scratch.extend_from_slice(slice);
        }
        let _ = buf.Unlock();
    }

    Ok(inspect_and_normalize_annex_b(
        scratch,
        clean_point,
        cached_sps_pps,
        out_nal,
    ))
}

fn try_seed_sps_pps_from_media_type(media_type: &IMFMediaType, cached_sps_pps: &mut Vec<u8>) {
    let Ok(size) = (unsafe { media_type.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) }) else {
        return;
    };
    if size == 0 || size > 4096 {
        return;
    }
    let mut blob = vec![0u8; size as usize];
    if unsafe { media_type.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut blob, None) }.is_ok() {
        let mut tmp = Vec::new();
        let _ = inspect_and_normalize_annex_b(&blob, false, cached_sps_pps, &mut tmp);
    }
}

/// Converts packed 32-bit BGRA or RGBA pixels (even `width` and `height`) into planar NV12
/// (`width * height * 3 / 2` bytes) using BT.601 studio-range integer arithmetic and 2x2 chroma
/// averaging. Reuses `dst` capacity so steady-state frames perform zero heap allocations.
pub(crate) fn convert_rgbx_to_nv12(
    src: &[u8],
    width: usize,
    height: usize,
    pix_fmt: PixelFormat,
    dst: &mut Vec<u8>,
) {
    let y_size = width * height;
    let total_size = y_size + y_size / 2;
    if dst.len() != total_size {
        dst.resize(total_size, 0);
    }

    let (r_off, g_off, b_off) = match pix_fmt {
        PixelFormat::Bgra => (2usize, 1usize, 0usize),
        PixelFormat::Rgba => (0usize, 1usize, 2usize),
    };

    let (y_plane, uv_plane) = dst.split_at_mut(y_size);
    let src_stride = width * 4;

    for row in (0..height).step_by(2) {
        let s0 = &src[row * src_stride..(row + 1) * src_stride];
        let s1 = &src[(row + 1) * src_stride..(row + 2) * src_stride];
        let (y0, y1) = y_plane[row * width..(row + 2) * width].split_at_mut(width);
        let uv_row = &mut uv_plane[(row / 2) * width..(row / 2 + 1) * width];

        for col in (0..width).step_by(2) {
            let p00 = col * 4;
            let p01 = p00 + 4;

            let r00 = s0[p00 + r_off] as i32;
            let g00 = s0[p00 + g_off] as i32;
            let b00 = s0[p00 + b_off] as i32;

            let r01 = s0[p01 + r_off] as i32;
            let g01 = s0[p01 + g_off] as i32;
            let b01 = s0[p01 + b_off] as i32;

            let r10 = s1[p00 + r_off] as i32;
            let g10 = s1[p00 + g_off] as i32;
            let b10 = s1[p00 + b_off] as i32;

            let r11 = s1[p01 + r_off] as i32;
            let g11 = s1[p01 + g_off] as i32;
            let b11 = s1[p01 + b_off] as i32;

            y0[col] = (((66 * r00 + 129 * g00 + 25 * b00 + 128) >> 8) + 16).clamp(16, 235) as u8;
            y0[col + 1] =
                (((66 * r01 + 129 * g01 + 25 * b01 + 128) >> 8) + 16).clamp(16, 235) as u8;
            y1[col] = (((66 * r10 + 129 * g10 + 25 * b10 + 128) >> 8) + 16).clamp(16, 235) as u8;
            y1[col + 1] =
                (((66 * r11 + 129 * g11 + 25 * b11 + 128) >> 8) + 16).clamp(16, 235) as u8;

            let r_avg = (r00 + r01 + r10 + r11 + 2) >> 2;
            let g_avg = (g00 + g01 + g10 + g11 + 2) >> 2;
            let b_avg = (b00 + b01 + b10 + b11 + 2) >> 2;

            uv_row[col] =
                (((-38 * r_avg - 74 * g_avg + 112 * b_avg + 128) >> 8) + 128).clamp(16, 240) as u8;
            uv_row[col + 1] =
                (((112 * r_avg - 94 * g_avg - 18 * b_avg + 128) >> 8) + 128).clamp(16, 240) as u8;
        }
    }
}

/// Scans an Annex-B H.264 bitstream for 3-byte (`00 00 01`) and 4-byte (`00 00 00 01`) start
/// codes, caches SPS (7) and PPS (8) NAL units, detects IDR (5) keyframes, and ensures every
/// emitted keyframe includes inline SPS+PPS for WebCodecs `VideoDecoder`.
pub(crate) fn inspect_and_normalize_annex_b(
    bytes: &[u8],
    clean_point: bool,
    cached_sps_pps: &mut Vec<u8>,
    out_nal: &mut Vec<u8>,
) -> bool {
    let mut nal_spans: Vec<(usize, usize, usize)> = Vec::new(); // (start_code_pos, payload_pos, end_pos)
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        let start_len = if bytes[i] == 0 && bytes[i + 1] == 0 {
            if i + 4 <= bytes.len() && bytes[i + 2] == 0 && bytes[i + 3] == 1 {
                4
            } else if bytes[i + 2] == 1 {
                3
            } else {
                0
            }
        } else {
            0
        };

        if start_len > 0 {
            if let Some(last) = nal_spans.last_mut() {
                last.2 = i;
            }
            nal_spans.push((i, i + start_len, bytes.len()));
            i += start_len;
        } else {
            i += 1;
        }
    }

    let mut has_idr = false;
    let mut has_sps = false;
    let mut new_sps_pps = Vec::new();

    for &(sc_pos, payload_pos, end_pos) in &nal_spans {
        if payload_pos >= end_pos {
            continue;
        }
        let nal_type = bytes[payload_pos] & 0x1f;
        match nal_type {
            5 => has_idr = true,
            7 => {
                has_sps = true;
                new_sps_pps.extend_from_slice(&bytes[sc_pos..end_pos]);
            }
            8 => {
                new_sps_pps.extend_from_slice(&bytes[sc_pos..end_pos]);
            }
            _ => {}
        }
    }

    if !new_sps_pps.is_empty() && has_sps {
        *cached_sps_pps = new_sps_pps;
    }

    let is_key = clean_point || has_idr;
    out_nal.clear();
    if is_key && !has_sps && !cached_sps_pps.is_empty() {
        out_nal.extend_from_slice(cached_sps_pps);
    }
    out_nal.extend_from_slice(bytes);
    is_key
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop::H264EncoderBackend;

    #[test]
    fn rgbx_to_nv12_converts_bgra_and_rgba_accurately() {
        let (w, h) = (4usize, 4usize);
        // Solid red in RGBA = [255, 0, 0, 255], in BGRA = [0, 0, 255, 255]
        let mut rgba = Vec::with_capacity(w * h * 4);
        let mut bgra = Vec::with_capacity(w * h * 4);
        for _ in 0..(w * h) {
            rgba.extend_from_slice(&[255, 0, 0, 255]);
            bgra.extend_from_slice(&[0, 0, 255, 255]);
        }

        let mut nv12_rgba = Vec::new();
        let mut nv12_bgra = Vec::new();
        convert_rgbx_to_nv12(&rgba, w, h, PixelFormat::Rgba, &mut nv12_rgba);
        convert_rgbx_to_nv12(&bgra, w, h, PixelFormat::Bgra, &mut nv12_bgra);

        assert_eq!(nv12_rgba.len(), w * h * 3 / 2);
        assert_eq!(nv12_rgba, nv12_bgra, "BGRA and RGBA conversions must match");
        // BT.601 studio-range red: Y=81, U=90, V=240
        assert!((nv12_rgba[0] as i32 - 81).abs() <= 2);
        let uv_start = w * h;
        assert!((nv12_rgba[uv_start] as i32 - 90).abs() <= 2);
        assert!((nv12_rgba[uv_start + 1] as i32 - 240).abs() <= 2);

        // Pure black and pure white luminance checks
        let black = vec![0u8; w * h * 4];
        let white = vec![255u8; w * h * 4];
        let mut nv12_black = Vec::new();
        let mut nv12_white = Vec::new();
        convert_rgbx_to_nv12(&black, w, h, PixelFormat::Bgra, &mut nv12_black);
        convert_rgbx_to_nv12(&white, w, h, PixelFormat::Bgra, &mut nv12_white);
        assert_eq!(nv12_black[0], 16);
        assert_eq!(nv12_white[0], 235);
    }

    #[test]
    fn annex_b_inspection_detects_idr_and_caches_sps_pps() {
        let sps_pps_idr = [
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xe0, 0x1f, // SPS (4-byte start code)
            0x00, 0x00, 0x01, 0x68, 0xce, 0x38, 0x80, // PPS (3-byte start code)
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, // IDR
        ];
        let mut cache = Vec::new();
        let mut out = Vec::new();

        assert!(inspect_and_normalize_annex_b(&sps_pps_idr, false, &mut cache, &mut out));
        assert_eq!(out, sps_pps_idr);
        assert_eq!(cache, sps_pps_idr[..15]);

        // Non-IDR P-frame must report false and not prepend SPS/PPS.
        let p_frame = [0x00, 0x00, 0x00, 0x01, 0x41, 0x9a, 0x22];
        assert!(!inspect_and_normalize_annex_b(&p_frame, false, &mut cache, &mut out));
        assert_eq!(out, p_frame);

        // IDR missing inline SPS/PPS (marked via clean_point or type 5) must get cached SPS+PPS prepended.
        let bare_idr = [0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x99];
        assert!(inspect_and_normalize_annex_b(&bare_idr, true, &mut cache, &mut out));
        assert!(out.starts_with(&cache));
        assert!(out.ends_with(&bare_idr));
    }

    #[test]
    fn mf_hardware_h264_smoke_and_fallback() {
        let (w, h) = (640usize, 360usize);
        let mut frame = vec![32u8; w * h * 4];
        let mut nal = Vec::new();

        match MfH264Encoder::new(w as u32, h as u32, 75, 30) {
            Ok(mut enc) => {
                eprintln!("[test] Hardware H.264 encoder active: {}", enc.friendly_name());
                let mut got_key = false;
                let mut ts = 0u64;
                for i in 0..8 {
                    if i > 0 {
                        for chunk in frame.chunks_exact_mut(4).take(w * 120) {
                            chunk[0] = (i * 28) as u8;
                            chunk[1] = 100;
                            chunk[2] = 180;
                        }
                    }
                    if let Ok(Some(is_key)) = enc.encode_frame(
                        &frame,
                        PixelFormat::Bgra,
                        ts,
                        i == 0 || i == 5,
                        &mut nal,
                    ) {
                        assert!(!nal.is_empty());
                        if i == 0 || is_key {
                            got_key = true;
                        }
                    }
                    ts += 33;
                }
                assert!(got_key, "Hardware H.264 encoder must emit at least one keyframe");
            }
            Err(e) => {
                eprintln!("[test] No hardware H.264 MFT usable on this host ({}); testing fallback", e);
            }
        }

        // Explicitly verify software fallback path works cleanly regardless of host GPU.
        let mut hw_failed = true;
        let mut backend =
            H264EncoderBackend::create(w, h, 75, 30, &mut hw_failed).expect("fallback init");
        assert!(matches!(backend, H264EncoderBackend::Software(_)));
        let key0 = backend
            .encode_frame(&frame, PixelFormat::Bgra, 0, true, &mut nal)
            .expect("fallback keyframe");
        assert_eq!(key0, Some(true));
        assert!(!nal.is_empty());

        for chunk in frame.chunks_exact_mut(4).take(w * 80) {
            chunk[0] = 210;
            chunk[1] = 90;
            chunk[2] = 45;
        }
        let delta1 = backend
            .encode_frame(&frame, PixelFormat::Bgra, 33, false, &mut nal)
            .expect("fallback delta");
        assert!(delta1.is_some());
        assert!(!nal.is_empty());
    }
}
