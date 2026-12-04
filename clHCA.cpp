// Copyright (c) 2017 にゃが

//--------------------------------------------------
// インクルード
//--------------------------------------------------
#include <stdio.h>
#include <memory.h>
#include <string.h>
#include <utility>
#include "clHCA.h"

#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#define HCA_USE_SSE2 1
#include <emmintrin.h>
#else
#define HCA_USE_SSE2 0
#endif

//--------------------------------------------------
// インライン関数
//--------------------------------------------------
#ifdef _MSC_VER
#define __builtin_bswap16 _byteswap_ushort
#define __builtin_bswap32 _byteswap_ulong
#define __builtin_bswap64 _byteswap_uint64
#endif // _MSC_VER
inline short bswap(short v) { return __builtin_bswap16(v); }
inline unsigned short bswap(unsigned short v) { return __builtin_bswap16(v); }
inline int bswap(int v) { return __builtin_bswap32(v); }
inline unsigned int bswap(unsigned int v) { return __builtin_bswap32(v); }
inline long long bswap(long long v) { return __builtin_bswap64(v); }
inline unsigned long long bswap(unsigned long long v) { return __builtin_bswap64(v); }

inline float bswap(float v) { unsigned int i = bswap(*(unsigned int *)&v); return *(float *)&i; }
inline unsigned int ceil2(unsigned int a, unsigned int b) { return (b>0) ? (a / b + ((a%b) ? 1 : 0)) : 0; }
template <class T> inline T clamp(T val, T min, T max) { return (val > max) ? max : (val < min) ? min : val; }

//--------------------------------------------------
// コンストラクタ
//--------------------------------------------------
clHCA::clHCA(unsigned int ciphKey1, unsigned int ciphKey2, unsigned int subKey) :
    _ciph_key1(ciphKey1), _ciph_key2(ciphKey2), _ath(), _cipher(), hcafileptr(nullptr)
{
    if (subKey)
    {
        unsigned long long key = DeriveKey((unsigned long long) _ciph_key2 << 32 | _ciph_key1, subKey);
        _ciph_key1 = key & 0xFFFFFFFF;
        _ciph_key2 = key >> 32;
    }
}

unsigned long long clHCA::DeriveKey(unsigned long long key, unsigned int subKey)
{
    // keycode * ((subkey << 16) | (u16)(~subkey + 2))
    if (subKey)
    {
        key *= ((unsigned long long)subKey << 16) | ((unsigned short)~subKey + 2u);
    }
    return key;
}

clHCA &clHCA::operator=(clHCA &&other) noexcept
{
    delete[] hcafileptr;
    hcafileptr = other.hcafileptr;
    other.hcafileptr = nullptr;
    _version = other._version;
    _dataOffset = other._dataOffset;
    _channelCount = other._channelCount;
    _samplingRate = other._samplingRate;
    _blockCount = other._blockCount;
    _muteHeader = other._muteHeader;
    _muteFooter = other._muteFooter;
    _blockSize = other._blockSize;
    _comp_r01 = other._comp_r01;
    _comp_r02 = other._comp_r02;
    _comp_r03 = other._comp_r03;
    _comp_r04 = other._comp_r04;
    _comp_r05 = other._comp_r05;
    _comp_r06 = other._comp_r06;
    _comp_r07 = other._comp_r07;
    _comp_r08 = other._comp_r08;
    _comp_r09 = other._comp_r09;
    _ms_stereo = other._ms_stereo;
    _vbr_r01 = other._vbr_r01;
    _vbr_r02 = other._vbr_r02;
    _ath_type = other._ath_type;
    _loopStart = other._loopStart;
    _loopEnd = other._loopEnd;
    _loopCount = other._loopCount;
    _loopNum = other._loopNum;
    _loop_r01 = other._loop_r01;
    _loopFlg = other._loopFlg;
    _ciph_type = other._ciph_type;
    _ciph_key1 = other._ciph_key1;
    _ciph_key2 = other._ciph_key2;
    _rva_volume = other._rva_volume;
    _comm_len = other._comm_len;
    _ath = other._ath;
    _cipher = other._cipher;
    _volume = other._volume;
    _mode = other._mode;
    _modeFunction = other._modeFunction;
    _wavheadersize = other._wavheadersize;
    _frameOffsets = std::move(other._frameOffsets);
    _blockRandom = std::move(other._blockRandom);
    return *this;
}

clHCA::~clHCA()
{
    delete[] hcafileptr;
}

//--------------------------------------------------
// HCAチェック
//--------------------------------------------------
bool clHCA::CheckFile(void *data, unsigned int size) {
    return (data&&size >= 4 && (*(unsigned int *)data & 0x7F7F7F7F) == 0x00414348);
}

//--------------------------------------------------
// チェックサム
//--------------------------------------------------
unsigned short clHCA::CheckSum(void *data, int size, unsigned short sum) {
    static unsigned short v[] = {
        0x0000,0x8005,0x800F,0x000A,0x801B,0x001E,0x0014,0x8011,0x8033,0x0036,0x003C,0x8039,0x0028,0x802D,0x8027,0x0022,
        0x8063,0x0066,0x006C,0x8069,0x0078,0x807D,0x8077,0x0072,0x0050,0x8055,0x805F,0x005A,0x804B,0x004E,0x0044,0x8041,
        0x80C3,0x00C6,0x00CC,0x80C9,0x00D8,0x80DD,0x80D7,0x00D2,0x00F0,0x80F5,0x80FF,0x00FA,0x80EB,0x00EE,0x00E4,0x80E1,
        0x00A0,0x80A5,0x80AF,0x00AA,0x80BB,0x00BE,0x00B4,0x80B1,0x8093,0x0096,0x009C,0x8099,0x0088,0x808D,0x8087,0x0082,
        0x8183,0x0186,0x018C,0x8189,0x0198,0x819D,0x8197,0x0192,0x01B0,0x81B5,0x81BF,0x01BA,0x81AB,0x01AE,0x01A4,0x81A1,
        0x01E0,0x81E5,0x81EF,0x01EA,0x81FB,0x01FE,0x01F4,0x81F1,0x81D3,0x01D6,0x01DC,0x81D9,0x01C8,0x81CD,0x81C7,0x01C2,
        0x0140,0x8145,0x814F,0x014A,0x815B,0x015E,0x0154,0x8151,0x8173,0x0176,0x017C,0x8179,0x0168,0x816D,0x8167,0x0162,
        0x8123,0x0126,0x012C,0x8129,0x0138,0x813D,0x8137,0x0132,0x0110,0x8115,0x811F,0x011A,0x810B,0x010E,0x0104,0x8101,
        0x8303,0x0306,0x030C,0x8309,0x0318,0x831D,0x8317,0x0312,0x0330,0x8335,0x833F,0x033A,0x832B,0x032E,0x0324,0x8321,
        0x0360,0x8365,0x836F,0x036A,0x837B,0x037E,0x0374,0x8371,0x8353,0x0356,0x035C,0x8359,0x0348,0x834D,0x8347,0x0342,
        0x03C0,0x83C5,0x83CF,0x03CA,0x83DB,0x03DE,0x03D4,0x83D1,0x83F3,0x03F6,0x03FC,0x83F9,0x03E8,0x83ED,0x83E7,0x03E2,
        0x83A3,0x03A6,0x03AC,0x83A9,0x03B8,0x83BD,0x83B7,0x03B2,0x0390,0x8395,0x839F,0x039A,0x838B,0x038E,0x0384,0x8381,
        0x0280,0x8285,0x828F,0x028A,0x829B,0x029E,0x0294,0x8291,0x82B3,0x02B6,0x02BC,0x82B9,0x02A8,0x82AD,0x82A7,0x02A2,
        0x82E3,0x02E6,0x02EC,0x82E9,0x02F8,0x82FD,0x82F7,0x02F2,0x02D0,0x82D5,0x82DF,0x02DA,0x82CB,0x02CE,0x02C4,0x82C1,
        0x8243,0x0246,0x024C,0x8249,0x0258,0x825D,0x8257,0x0252,0x0270,0x8275,0x827F,0x027A,0x826B,0x026E,0x0264,0x8261,
        0x0220,0x8225,0x822F,0x022A,0x823B,0x023E,0x0234,0x8231,0x8213,0x0216,0x021C,0x8219,0x0208,0x820D,0x8207,0x0202,
    };
    for (unsigned char *s = (unsigned char *)data, *e = s + size; s<e; s++)sum = (sum << 8) ^ v[(sum >> 8) ^ *s];
    return sum;
}

//--------------------------------------------------
// ヘッダ情報をコンソール出力
//--------------------------------------------------
bool clHCA::PrintInfo(const char *filenameHCA) {

    // チェック
    if (!(filenameHCA))return false;

    // HCAファイルを開く
    FILE *fp = fopen(filenameHCA, "rb");
    if (!fp) {
        printf("Error: ファイルが開けませんでした。\n");
        return false;
    }

    // ヘッダチェック
    stHeader header;
    memset(&header, 0, sizeof(header));
    fread(&header, sizeof(header), 1, fp);
    if (!CheckFile(&header, sizeof(header))) {
        printf("Error: HCAファイルではありません。\n");
        fclose(fp); return false;
    }

    // ヘッダ解析
    header.dataOffset = bswap(header.dataOffset);
    unsigned char *data = new unsigned char[header.dataOffset];
    if (!data) {
        printf("Error: メモリ不足です。\n");
        fclose(fp); return false;
    }
    fseek(fp, 0, SEEK_SET);
    fread(data, header.dataOffset, 1, fp);

    unsigned char *s = (unsigned char *)data;
    unsigned int size = header.dataOffset;

    // サイズチェック
    if (size<sizeof(stHeader)) {
        printf("Error: ヘッダのサイズが小さすぎます。\n");
        delete[] data; fclose(fp); return false;
    }

    // HCA
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00414348) {
        stHeader *hca = (stHeader *)s; s += sizeof(stHeader);
        _version = bswap(hca->version);
        _dataOffset = bswap(hca->dataOffset);
        printf("コーデック: HCA\n");
        printf("バージョン: %d.%d\n", _version >> 8, _version & 0xFF);
        if (_version > 0x0300) {
            printf("※ 未確認のバージョンです。v3.0として扱います。\n");
        }
        //if(size<_dataOffset)return false;
        if (CheckSum(hca, _dataOffset))printf("※ ヘッダが破損しています。改変してる場合もこの警告が出ます。\n");
    }
    else {
        printf("※ HCAチャンクがありません。再生に必要な情報です。\n");
    }

    // fmt
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00746D66) {
        stFormat *fmt = (stFormat *)s; s += sizeof(stFormat);
        _channelCount = fmt->channelCount;
        _samplingRate = bswap(fmt->samplingRate << 8);
        _blockCount = bswap(fmt->blockCount);
        _muteHeader = bswap(fmt->muteHeader);
        _muteFooter = bswap(fmt->muteFooter);
        switch (_channelCount) {
        case 1:printf("チャンネル数: モノラル (1チャンネル)\n"); break;
        case 2:printf("チャンネル数: ステレオ (2チャンネル)\n"); break;
        default:printf("チャンネル数: %dチャンネル\n", _channelCount); break;
        }
        if (!(_channelCount >= 1 && _channelCount <= 16)) {
            printf("※ チャンネル数の範囲は1～16です。\n");
        }
        printf("サンプリングレート: %dHz\n", _samplingRate);
        if (!(_samplingRate >= 1 && _samplingRate <= 0x7FFFFF)) {
            printf("※ サンプリングレートの範囲は1～8388607(0x7FFFFF)です。\n");
        }
        printf("ブロック数: %d\n", _blockCount);
        printf("先頭無音ブロック数: %d\n", (_muteHeader - 0x80) / 0x400);
        printf("末尾無音サンプル数: %d\n", _muteFooter);
    }
    else {
        printf("※ fmtチャンクがありません。再生に必要な情報です。\n");
    }

    // comp
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x706D6F63) {
        stCompress *comp = (stCompress *)s; s += sizeof(stCompress);
        _blockSize = bswap(comp->blockSize);
        _comp_r01 = comp->r01;
        _comp_r02 = comp->r02;
        _comp_r03 = comp->r03;
        _comp_r04 = comp->r04;
        _comp_r05 = comp->r05;
        _comp_r06 = comp->r06;
        _comp_r07 = comp->r07;
        _comp_r08 = comp->r08;
        _ms_stereo = comp->reserve1;
        if (_blockSize) {
            unsigned int bps = _samplingRate * _blockSize / 128;
            if (bps<1000000)printf("ビットレート: %gkbps CBR (固定ビットレート)\n", bps / 1000.0f);
            else printf("ビットレート: %gMbps CBR (固定ビットレート)\n", bps / 1000000.0f);
            printf("ブロックサイズ: 0x%X\n", _blockSize);
        }
        else {
            printf("ブロックサイズ: 0 (VBR)\n");
        }
        printf("comp1 (最小分解能): %d\n", _comp_r01);
        printf("comp2 (最大分解能): %d\n", _comp_r02);
        if (_version < 0x0300) {
            if (!(_comp_r01 == 1 && _comp_r02 == 15)) {
                printf("※ v2.0以前では、comp1は1、comp2は15で固定されています。\n");
            }
        }
        else if (!(_comp_r01 <= _comp_r02 && _comp_r02 <= 15)) {
            printf("※ v3.0のcomp1とcomp2の範囲は0<=comp1<=comp2<=15です。\n");
        }
        if (_comp_r01 == 0) {
            printf("※ 最小分解能が0のため、ノイズ補間が有効です。(v3.0)\n");
        }
        printf("comp3: %d\n", _comp_r03);
        if (!_comp_r03) {
            printf("※ comp3は1以上の値です。\n");
        }
        printf("comp4: %d\n", _comp_r04);
        if (_comp_r04 & HCA_CHANNEL_CONFIG_AMBISONICS) {
            printf("※ アンビソニックス (v3.02)\n");
        }
        printf("comp5: %d\n", _comp_r05);
        printf("comp6: %d\n", _comp_r06);
        printf("comp7: %d\n", _comp_r07);
        printf("comp8: %d\n", _comp_r08);
        printf("M/Sステレオ: %s\n", _ms_stereo ? "あり (v3.0)" : "なし");
    }

    // dec
    else if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00636564) {
        stDecode *dec = (stDecode *)s; s += sizeof(stDecode);
        _blockSize = bswap(dec->blockSize);
        _comp_r01 = dec->r01;
        _comp_r02 = dec->r02;
        _comp_r03 = dec->r04;
        _comp_r04 = dec->r03;
        _comp_r05 = dec->count1 + 1;
        _comp_r06 = ((dec->enableCount2) ? dec->count2 : dec->count1) + 1;
        _comp_r07 = _comp_r05 - _comp_r06;
        _comp_r08 = 0;
        if (_blockSize) {
            unsigned int bps = _samplingRate * _blockSize / 128;
            if (bps<1000000)printf("ビットレート: %gkbps CBR (固定ビットレート)\n", bps / 1000.0f);
            else printf("ビットレート: %gMbps CBR (固定ビットレート)\n", bps / 1000000.0f);
            printf("ブロックサイズ: 0x%X\n", _blockSize);
        }
        else {
            printf("ブロックサイズ: 0 (VBR)\n");
        }
        printf("dec1: %d\n", _comp_r01);
        printf("dec2: %d\n", _comp_r02);
        if (!(/*_comp_r01 >= 0 &&*/ _comp_r01 <= _comp_r02 && _comp_r02 <= 0x1F)) {
            printf("※ dec1とdec2の範囲は0<=dec1<=dec2<=31です。v2.0現在、dec1は1、dec2は15で固定されています。\n");
        }
        printf("dec3: %d\n", _comp_r03);
        if (!_comp_r03) {
            printf("※ dec3は再生時に1以上の値に修正されます。\n");
        }
        printf("dec4: %d\n", _comp_r04);
        printf("dec5: %d\n", _comp_r05);
        printf("dec6: %d\n", _comp_r06);
        printf("dec7: %d\n", _comp_r07);
    }
    else {
        printf("※ compチャンクまたはdecチャンクがありません。再生に必要な情報です。\n");
    }

    // vbr
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00726276) {
        stVBR *vbr = (stVBR *)s; s += sizeof(stVBR);
        _vbr_r01 = bswap(vbr->r01);
        _vbr_r02 = bswap(vbr->r02);
        printf("ビットレート: VBR (可変ビットレート)\n");
        if (!(_blockSize == 0)) {
            printf("※ compまたはdecチャンクですでにCBRが指定されています。\n");
        }
        printf("VBR最大フレームサイズ: 0x%X\n", _vbr_r01);
        if (!(_vbr_r01 > 8 && _vbr_r01 <= 0x1FF)) {
            printf("※ VBR最大フレームサイズの範囲は9～511(0x1FF)です。\n");
        }
        printf("VBRノイズレベル: %d\n", _vbr_r02);
    }
    else {
        _vbr_r01 = 0;
        _vbr_r02 = 0;
    }

    // ath
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00687461) {
        stATH *ath = (stATH *)s; s += 6;//s+=sizeof(stATH);
        _ath_type = bswap(ath->type);
        printf("ATHタイプ:%d ※v2.0から廃止されています。\n", _ath_type);
    }
    else {
        if (_version<0x200) {
            printf("ATHタイプ:1 ※v2.0から廃止されています。\n");
        }
    }

    // loop
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x706F6F6C) {
        stLoop *loop = (stLoop *)s; s += sizeof(stLoop);
        _loopStart = bswap(loop->start);
        _loopEnd = bswap(loop->end);
        _loopCount = bswap(loop->count);
        _loop_r01 = bswap(loop->r01);
        printf("ループ開始ブロック: %d\n", _loopStart);
        printf("ループ終了ブロック: %d\n", _loopEnd);
        if (!(/*_loopStart >= 0 &&*/ _loopStart <= _loopEnd && _loopEnd<_blockCount)) {
            printf("※ ループ開始ブロックとループ終了ブロックの範囲は、0<=ループ開始ブロック<=ループ終了ブロック<ブロック数 です。\n");
        }
        if (_loopCount == 0x80) {
            printf("ループ回数: 無限ループ\n");
        }
        else {
            printf("ループ回数: %d回\n", _loopCount);
        }
        printf("ループ情報1: %d\n", _loop_r01);
    }

    // ciph
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x68706963) {
        stCipher *ciph = (stCipher *)s; s += 6;//s+=sizeof(stCipher);
        _ciph_type = bswap(ciph->type);
        switch (_ciph_type) {
        case 0:printf("暗号化タイプ: なし\n"); break;
        case 1:printf("暗号化タイプ: 鍵無し暗号化\n"); break;
        case 0x38:printf("暗号化タイプ: 鍵有り暗号化 ※正しい鍵を使わないと出力波形がおかしくなります。\n"); break;
        default:printf("暗号化タイプ: %d\n", _ciph_type); break;
        }
        if (!(_ciph_type == 0 || _ciph_type == 1 || _ciph_type == 0x38)) {
            printf("※ この暗号化タイプは、v2.0現在再生できません。\n");
        }
    }

    // rva
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00617672) {
        stRVA *rva = (stRVA *)s; s += sizeof(stRVA);
        _rva_volume = bswap(rva->volume);
        printf("相対ボリューム調節: %g倍\n", _rva_volume);
    }

    // comm
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x6D6D6F63) {
        stComment *comm = (stComment *)s; s += 5;//s+=sizeof(stComment);
        _comm_len = comm->len;
        _comm_comment = (char *)s;
        printf("コメント: %s\n", _comm_comment);
    }

    delete[] data;

    // 閉じる
    fclose(fp);

    return true;
}

//--------------------------------------------------
// 復号化
//--------------------------------------------------
bool clHCA::Decrypt(const char *filenameHCA) {

    // チェック
    if (!(filenameHCA))return false;

    // HCAファイルを開く
    FILE *fp = fopen(filenameHCA, "r+b");
    if (!fp)return false;

    // ヘッダチェック
    stHeader header;
    memset(&header, 0, sizeof(header));
    fread(&header, sizeof(header), 1, fp);
    if (!CheckFile(&header, sizeof(header))) { fclose(fp); return false; }

    // ヘッダ解析
    header.dataOffset = bswap(header.dataOffset);
    unsigned char *data = new unsigned char[header.dataOffset];
    if (!data) { fclose(fp); return false; }
    fseek(fp, 0, SEEK_SET);
    fread(data, header.dataOffset, 1, fp);

    unsigned char *s = (unsigned char *)data;
    unsigned int size = header.dataOffset;

    // サイズチェック
    if (size<sizeof(stHeader)) { delete[] data; fclose(fp); return false; }

    // HCA
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00414348) {
        stHeader *hca = (stHeader *)s; s += sizeof(stHeader);
        hca->hca &= 0x7F7F7F7F;
        _version = bswap(hca->version);
        _dataOffset = bswap(hca->dataOffset);
    }
    else {
        delete[] data; fclose(fp); return false;
    }

    // fmt
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00746D66) {
        stFormat *fmt = (stFormat *)s; s += sizeof(stFormat);
        fmt->fmt &= 0x7F7F7F7F;
        _samplingRate = bswap(fmt->samplingRate << 8);
        _blockCount = bswap(fmt->blockCount);
    }
    else {
        delete[] data; fclose(fp); return false;
    }

    // comp
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x706D6F63) {
        stCompress *comp = (stCompress *)s; s += sizeof(stCompress);
        comp->comp &= 0x7F7F7F7F;
        _blockSize = bswap(comp->blockSize);
    }

    // dec
    else if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00636564) {
        stDecode *dec = (stDecode *)s; s += sizeof(stDecode);
        dec->dec &= 0x7F7F7F7F;
        _blockSize = bswap(dec->blockSize);
    }
    else {
        delete[] data; fclose(fp); return false;
    }

    // vbr
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00726276) {
        stVBR *vbr = (stVBR *)s; s += sizeof(stVBR);
        vbr->vbr &= 0x7F7F7F7F;
        _vbr_r01 = bswap(vbr->r01);
        _vbr_r02 = bswap(vbr->r02);
    }
    else {
        _vbr_r01 = 0;
        _vbr_r02 = 0;
    }

    // ath
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00687461) {
        stATH *ath = (stATH *)s; s += 6;//s+=sizeof(stATH);
        ath->ath &= 0x7F7F7F7F;
        _ath_type = bswap(ath->type);
        //ath->type=0;
    }
    else {
        if (_version<0x200)_ath_type = 1;
    }

    // loop
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x706F6F6C) {
        stLoop *loop = (stLoop *)s; s += sizeof(stLoop);
        loop->loop &= 0x7F7F7F7F;
    }

    // ciph
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x68706963) {
        stCipher *ciph = (stCipher *)s; s += 6;//s+=sizeof(stCipher);
        ciph->ciph &= 0x7F7F7F7F;
        _ciph_type = bswap(ciph->type);
        ciph->type = 0;
    }

    // rva
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00617672) {
        stRVA *rva = (stRVA *)s; s += sizeof(stRVA);
        rva->rva &= 0x7F7F7F7F;
    }

    // comm
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x6D6D6F63) {
        stComment *comm = (stComment *)s; s += 5;//s+=sizeof(stComment);
        comm->comm &= 0x7F7F7F7F;
        s += comm->len;
    }

    // pad
    if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00646170) {
        stPadding *pad = (stPadding *)s; s += sizeof(stPadding);
        pad->pad &= 0x7F7F7F7F;
    }

    // 初期化
    if (!_ath.Init(_ath_type, _samplingRate)) { delete[] data; fclose(fp); return false; }
    if (!_cipher.Init(_ciph_type, _ciph_key1, _ciph_key2)) { delete[] data; fclose(fp); return false; }

    // ブロックデータを読み込み (VBRではフレーム位置の索引が必要)
    fseek(fp, 0, SEEK_END);
    long fileSize = ftell(fp);
    size_t bodySize = (fileSize > (long)size) ? (size_t)(fileSize - size) : 0;
    if (_blockSize) {
        size_t cbrSize = (size_t)_blockCount * _blockSize;
        if (bodySize > cbrSize) bodySize = cbrSize;
    }
    std::vector<unsigned char> body(bodySize);
    fseek(fp, size, SEEK_SET);
    if (bodySize && fread(body.data(), 1, bodySize, fp) != bodySize) { delete[] data; fclose(fp); return false; }
    if (!BuildFrameIndex(body.data(), bodySize)) { delete[] data; fclose(fp); return false; }

    // ヘッダを書き込み
    *(unsigned short *)&data[size - 2] = bswap(CheckSum(data, size - 2));
    fseek(fp, 0, SEEK_SET);
    fwrite(data, size, 1, fp);
    delete[] data;

    // ブロックデータを復号化
    if (_ciph_type != 0) {
        for (unsigned int i = 0; i<_blockCount; i++) {
            unsigned char *frame = body.data() + _frameOffsets[i];
            unsigned int frameSize = _frameOffsets[i + 1] - _frameOffsets[i];
            _cipher.Mask(frame, frameSize);
            *(unsigned short *)&frame[frameSize - 2] = bswap(CheckSum(frame, frameSize - 2));
        }
        fseek(fp, size, SEEK_SET);
        fwrite(body.data(), 1, _frameOffsets[_blockCount], fp);
    }

    // 閉じる
    fclose(fp);

    return true;
}
//--------------------------------------------------
// Analyze and store information about HCA
//-------------------------------------------------
bool clHCA::Analyze(void *&wavptr, size_t &sz, const char *filenameHCA, float volume, int mode, int loop)
{
    wavptr = nullptr;
    sz = 0;
    // チェック
    if (!(filenameHCA))return false;

    // HCAファイルを開く
    FILE *fp = fopen(filenameHCA, "rb");
    if (!fp)return false;

    // チェック
    if (!(fp && (mode == 0 || mode == 8 || mode == 16 || mode == 24 || mode == 32) && loop >= 0))
    {
        fclose(fp);
        return false;
    }

    // 
    FILE *fp1 = (FILE *)fp;
    unsigned int address = ftell(fp1);

    // ヘッダチェック
    stHeader header;
    //memset(&header, 0, sizeof(header));
    fread(&header, sizeof(header), 1, fp1);
    if (!CheckFile(&header, sizeof(header)))
    {
        fclose(fp);
        return false;
    }

    _volume = volume;

    // ヘッダ解析
    header.dataOffset = bswap(header.dataOffset);
    unsigned char *data1 = new unsigned char[header.dataOffset];
    if (!data1) { fclose(fp1); return false; }
    fseek(fp1, address, SEEK_SET);
    fread(data1, header.dataOffset, 1, fp1);
    if (!Decode(data1, header.dataOffset, 0)) { delete[] data1;
    fclose(fp); return false; }

    // WAVEヘッダを書き込み
    struct stWAVEHeader {
        char riff[4];
        unsigned int riffSize;
        char wave[4];
        char fmt[4];
        unsigned int fmtSize;
        unsigned short fmtType;
        unsigned short fmtChannelCount;
        unsigned int fmtSamplingRate;
        unsigned int fmtSamplesPerSec;
        unsigned short fmtSamplingSize;
        unsigned short fmtBitCount;
    }wavRiff = { {'R','I','F','F'},0,{'W','A','V','E'},{'f','m','t',' '},0x10,0,0,0,0,0,0 };
    struct stWAVEsmpl {
        char smpl[4];
        unsigned int smplSize;
        unsigned int manufacturer;
        unsigned int product;
        unsigned int samplePeriod;
        unsigned int MIDIUnityNote;
        unsigned int MIDIPitchFraction;
        unsigned int SMPTEFormat;
        unsigned int SMPTEOffset;
        unsigned int sampleLoops;
        unsigned int samplerData;
        unsigned int loop_Identifier;
        unsigned int loop_Type;
        unsigned int loop_Start;
        unsigned int loop_End;
        unsigned int loop_Fraction;
        unsigned int loop_PlayCount;
    }wavSmpl = { {'s','m','p','l'},0x3C,0,0,0,0x3C,0,0,0,1,0x18,0,0,0,0,0,0 };
    struct stWAVEnote {
        char note[4];
        unsigned int noteSize;
        unsigned int dwName;
    }wavNote = { {'n','o','t','e'},0,0 };
    struct stWAVEdata {
        char data[4];
        unsigned int dataSize;
    }wavData = { {'d','a','t','a'},0 };
    wavRiff.fmtType = (mode>0) ? 1 : 3;
    wavRiff.fmtChannelCount = _channelCount;
    wavRiff.fmtBitCount = (mode>0) ? mode : 32;
    wavRiff.fmtSamplingRate = _samplingRate;
    wavRiff.fmtSamplingSize = wavRiff.fmtBitCount / 8 * wavRiff.fmtChannelCount;
    wavRiff.fmtSamplesPerSec = wavRiff.fmtSamplingRate*wavRiff.fmtSamplingSize;
    if (_loopFlg) {
        wavSmpl.samplePeriod = (unsigned int)(1 / (double)wavRiff.fmtSamplingRate * 1000000000);
        wavSmpl.loop_Start = _loopStart << 10;
        wavSmpl.loop_End = _loopEnd << 10;
        wavSmpl.loop_PlayCount = (_loopCount == 0x80) ? 0 : _loopCount;
    }
    else if (loop) {
        wavSmpl.loop_Start = 0;
        wavSmpl.loop_End = _blockCount << 10;
        _loopStart = 0;
        _loopEnd = _blockCount;
    }
    if (_comm_comment) {
        wavNote.noteSize = 4 + _comm_len + 1;
        if (wavNote.noteSize & 3)wavNote.noteSize += 4 - (wavNote.noteSize & 3);
    }
    wavData.dataSize = wavRiff.fmtSamplingSize*((_blockCount << 10) + (wavSmpl.loop_End - wavSmpl.loop_Start) * loop);
    wavRiff.riffSize = 0x1C + ((_loopFlg && !loop) ? sizeof(wavSmpl) : 0) + (_comm_comment ? 8 + wavNote.noteSize : 0) + sizeof(wavData) + wavData.dataSize;

    switch (mode) {
    case 0:_modeFunction = DecodeToMemory_DecodeModeFloat; _mode = 32; break;
    case 8:_modeFunction = DecodeToMemory_DecodeMode8bit; _mode = 8; break;
    case 16:_modeFunction = DecodeToMemory_DecodeMode16bit; _mode = 16; break;
    case 24:_modeFunction = DecodeToMemory_DecodeMode24bit; _mode = 24; break;
    case 32:_modeFunction = DecodeToMemory_DecodeMode32bit; _mode = 32; break;
    }

    sz = wavRiff.riffSize + 8;
    wavptr = operator new(sz);
    //memset(wavptr, 0, sz);
    int seekhead = 0;
    memcpy((char*)wavptr + seekhead, &wavRiff, sizeof(wavRiff));
    seekhead += sizeof(wavRiff);
    if (_loopFlg && !loop)
    {
        memcpy((char*)wavptr + seekhead, &wavSmpl, sizeof(wavSmpl));
        seekhead += sizeof(wavSmpl);
    }
    if (_comm_comment) {
        int address = seekhead;
        memcpy((char*)wavptr + seekhead, &wavNote, sizeof(wavNote));
        seekhead += sizeof(wavNote);
        strcpy((char*)wavptr + seekhead, _comm_comment);
        seekhead = address + 8 + wavNote.noteSize;
    }
    memcpy((char*)wavptr + seekhead, &wavData, sizeof(wavData));
    seekhead += sizeof(wavRiff);
    delete[] data1;

    // ブロックデータを読み込み (CBR: blockCount*blockSize, VBR: ファイル末尾まで)
    fseek(fp1, 0, SEEK_END);
    long fileSize = ftell(fp1);
    size_t bodySize = (fileSize > (long)header.dataOffset) ? (size_t)(fileSize - header.dataOffset) : 0;
    if (_blockSize) {
        bodySize = (size_t)_blockCount * _blockSize;  // CBR: short files are zero-filled as before
    }
    delete[] hcafileptr;
    hcafileptr = new unsigned char[bodySize + 1];
    memset(hcafileptr, 0, bodySize + 1);
    fseek(fp1, header.dataOffset, SEEK_SET);
    fread(hcafileptr, 1, bodySize, fp1);
    if (!BuildFrameIndex(hcafileptr, bodySize)) {
        delete[] hcafileptr; hcafileptr = nullptr;
        operator delete(wavptr); wavptr = nullptr; sz = 0;
        fclose(fp);
        return false;
    }
    BuildNoiseSeeds();

    _wavheadersize = wavRiff.riffSize - wavData.dataSize + 8;
    _loopNum = loop;
    // 閉じる
    fclose(fp);
    return true;
}

void clHCA::AsyncDecode(stChannel *channels, float *wavebuffer, unsigned int blocknum, void *outputwavptr, unsigned int chunksize, bool &stop)
{
    if (stop) return;
    unsigned int samplesize = _mode >> 3;
    char *outwavptr = (char *)outputwavptr + (samplesize * blocknum * _channelCount << 10) + _wavheadersize;
    unsigned int endblock = blocknum + chunksize;
	if (blocknum == 0)
	{
		for (unsigned int i = 0; i < _channelCount; ++i)
		{
			memset(&(channels[i].wav2), 0, 0x80 * sizeof(float));
		}
	}
    const unsigned int hfrChannels = HfrChannelCount();
    for (unsigned int currblock = blocknum ? blocknum - 1 : blocknum; currblock < endblock && currblock < _blockCount; ++currblock)
    {
        const unsigned int frameSize = _frameOffsets[currblock + 1] - _frameOffsets[currblock];
        clData d(hcafileptr + _frameOffsets[currblock], frameSize);
        _cipher.Mask(d.getData(), frameSize);
        int magic = d.GetBit(16); // Fixed as 0xFFFF
        if (magic == 0xFFFF) {
            // v3.0 noise RNG
            unsigned int random = _blockRandom.empty() ? 1 : _blockRandom[currblock];
            int a = (d.GetBit(9) << 8) - d.GetBit(7);
            for (unsigned int i = 0; i < _channelCount; ++i) channels[i].Decode1(&d, _comp_r09, a, _ath.GetTable(), _version, _comp_r01, _comp_r02);
            for (unsigned int i = 0; i < 8; ++i) {
                for (unsigned int j = 0; j < _channelCount; ++j) channels[j].Decode2(&d);
                const bool output = currblock >= blocknum || i == 7;
                for (unsigned int j = 0; j < hfrChannels; ++j) {
                    channels[j].DecodeNoise(_comp_r01, _ms_stereo, random);
                    if (output) channels[j].Decode3(_comp_r09, _comp_r08, _comp_r07 + _comp_r06, _comp_r05, _version);
                }
                if (output)
                {
                    for (unsigned int j = 0; j < _channelCount - 1; ++j) channels[j].Decode4(i, _comp_r05 - _comp_r06, _comp_r06, _comp_r07, _ms_stereo);
                    if (stop) return;
                    for (unsigned int j = 0; j < _channelCount; ++j) channels[j].Decode5(wavebuffer + j, _channelCount, _volume);
                }
                if (stop) return;
                if (currblock >= blocknum)
                {
                    unsigned int numsamples = _channelCount << 7;
                    _modeFunction(this, currblock, outwavptr, wavebuffer);
                    outwavptr += samplesize * numsamples;
                }
            }
        }
    }
}

void clHCA::DecodeToMemory_DecodeModeFloat(clHCA *clhca, unsigned int currblock, void *ptr, float *buffer) {
    char *wavptr = (char *)ptr;
    unsigned int numsamples = clhca->_channelCount << 7;
    unsigned int samplesize = clhca->_mode >> 3;
    unsigned int loopsize = ((clhca->_loopEnd - clhca->_loopStart) << 10) * samplesize *  clhca->_channelCount;
    if (clhca->_loopNum)
    {
        if (currblock < clhca->_loopStart)
        {
            memcpy(wavptr, buffer, numsamples * samplesize);
        }
        else if (currblock < clhca->_loopEnd)
        {
            for (unsigned int l = 0; l <= clhca->_loopNum; ++l)
            {
                memcpy(wavptr + l * loopsize, buffer, numsamples * samplesize);
            }
        }
        else
        {
            memcpy(wavptr + clhca->_loopNum * loopsize, buffer, numsamples * samplesize);
        }
    }
    else
    {
        memcpy(wavptr, buffer, numsamples * samplesize);
    }
}
void clHCA::DecodeToMemory_DecodeMode8bit (clHCA *clhca, unsigned int currblock, void *ptr, float *buffer) {
    char *wavptr = (char *)ptr;
    unsigned int numsamples = clhca->_channelCount << 7;
    unsigned int samplesize = clhca->_mode >> 3;
    unsigned int loopsize = ((clhca->_loopEnd - clhca->_loopStart) << 10) * samplesize *  clhca->_channelCount;
    if (clhca->_loopNum)
    {
        for (unsigned int j = 0; j < numsamples; ++j, wavptr += samplesize) {
            if (currblock < clhca->_loopStart)
            {
                DecodeToMemory_DecodeMode8bit(buffer[j], wavptr);
            }
            else if (currblock < clhca->_loopEnd)
            {
                for (unsigned int l = 0; l <= clhca->_loopNum; ++l)
                {
                    DecodeToMemory_DecodeMode8bit(buffer[j], wavptr + l * loopsize);
                }
            }
            else
            {
                DecodeToMemory_DecodeMode8bit(buffer[j], wavptr + clhca->_loopNum * loopsize);
            }
        }
    }
    else
    {
        for (unsigned int j = 0; j < numsamples; ++j, wavptr += samplesize) {
            DecodeToMemory_DecodeMode8bit(buffer[j], wavptr);
        }
    }
}
void clHCA::DecodeToMemory_DecodeMode16bit(clHCA *clhca, unsigned int currblock, void *ptr, float *buffer) {
    char *wavptr = (char *)ptr;
    unsigned int numsamples = clhca->_channelCount << 7;
    unsigned int samplesize = clhca->_mode >> 3;
    unsigned int loopsize = ((clhca->_loopEnd - clhca->_loopStart) << 10) * samplesize *  clhca->_channelCount;
    if (clhca->_loopNum)
    {
        for (unsigned int j = 0; j < numsamples; ++j, wavptr += samplesize) {
            if (currblock < clhca->_loopStart)
            {
                DecodeToMemory_DecodeMode16bit(buffer[j], wavptr);
            }
            else if (currblock < clhca->_loopEnd)
            {
                for (unsigned int l = 0; l <= clhca->_loopNum; ++l)
                {
                    DecodeToMemory_DecodeMode16bit(buffer[j], wavptr + l * loopsize);
                }
            }
            else
            {
                DecodeToMemory_DecodeMode16bit(buffer[j], wavptr + clhca->_loopNum * loopsize);
            }
        }
    }
    else
    {
        for (unsigned int j = 0; j < numsamples; ++j, wavptr += samplesize) {
            DecodeToMemory_DecodeMode16bit(buffer[j], wavptr);
        }
    }
}
void clHCA::DecodeToMemory_DecodeMode24bit(clHCA *clhca, unsigned int currblock, void *ptr, float *buffer) {
    char *wavptr = (char *)ptr;
    unsigned int numsamples = clhca->_channelCount << 7;
    unsigned int samplesize = clhca->_mode >> 3;
    unsigned int loopsize = ((clhca->_loopEnd - clhca->_loopStart) << 10) * samplesize *  clhca->_channelCount;
    if (clhca->_loopNum)
    {
        for (unsigned int j = 0; j < numsamples; ++j, wavptr += samplesize) {
            if (currblock < clhca->_loopStart)
            {
                DecodeToMemory_DecodeMode24bit(buffer[j], wavptr);
            }
            else if (currblock < clhca->_loopEnd)
            {
                for (unsigned int l = 0; l <= clhca->_loopNum; ++l)
                {
                    DecodeToMemory_DecodeMode24bit(buffer[j], wavptr + l * loopsize);
                }
            }
            else
            {
                DecodeToMemory_DecodeMode24bit(buffer[j], wavptr + clhca->_loopNum * loopsize);
            }
        }
    }
    else
    {
        for (unsigned int j = 0; j < numsamples; ++j, wavptr += samplesize) {
            DecodeToMemory_DecodeMode24bit(buffer[j], wavptr);
        }
    }
}
void clHCA::DecodeToMemory_DecodeMode32bit(clHCA *clhca, unsigned int currblock, void *ptr, float *buffer) {
    char *wavptr = (char *)ptr;
    unsigned int numsamples = clhca->_channelCount << 7;
    unsigned int samplesize = clhca->_mode >> 3;
    unsigned int loopsize = ((clhca->_loopEnd - clhca->_loopStart) << 10) * samplesize *  clhca->_channelCount;
    if (clhca->_loopNum)
    {
        for (unsigned int j = 0; j < numsamples; ++j, wavptr += samplesize) {
            if (currblock < clhca->_loopStart)
            {
                DecodeToMemory_DecodeMode32bit(buffer[j], wavptr);
            }
            else if (currblock < clhca->_loopEnd)
            {
                for (unsigned int l = 0; l <= clhca->_loopNum; ++l)
                {
                    DecodeToMemory_DecodeMode32bit(buffer[j], wavptr + l * loopsize);
                }
            }
            else
            {
                DecodeToMemory_DecodeMode32bit(buffer[j], wavptr + clhca->_loopNum * loopsize);
            }
        }
    }
    else
    {
        for (unsigned int j = 0; j < numsamples; ++j, wavptr += samplesize) {
            DecodeToMemory_DecodeMode32bit(buffer[j], wavptr);
        }
    }
}

void clHCA::DecodeToMemory_DecodeModeFloat(float f, void *ptr) {
    memcpy(ptr, &f, sizeof(float));
}
void clHCA::DecodeToMemory_DecodeMode8bit (float f, void *ptr) {
    int v = (int)(f * 0x7F + 0x80);
    memcpy(ptr, &v, 1);
}
void clHCA::DecodeToMemory_DecodeMode16bit(float f, void *ptr) {
    int v = (int)(f * 0x7FFF);
    memcpy(ptr, &v, 2);
}
void clHCA::DecodeToMemory_DecodeMode24bit(float f, void *ptr) {
    int v = (int)(f * 0x7FFFFF);
    memcpy(ptr, &v, 3);
}
void clHCA::DecodeToMemory_DecodeMode32bit(float f, void *ptr) {
    int v = (int)((double)f * 0x7FFFFFFF);
    memcpy(ptr, &v, 4);
}

unsigned int clHCA::get_channelCount() const
{
    return _channelCount;
}
unsigned int clHCA::get_blockCount() const
{
    return _blockCount;
}
unsigned int clHCA::get_blockSize() const
{
    return _blockSize;
}
unsigned int clHCA::get_version() const
{
    return _version;
}
bool clHCA::is_vbr() const
{
    return _blockSize == 0;
}

//--------------------------------------------------
// ATH
//--------------------------------------------------
clHCA::clATH::clATH() { Init0(); }
bool clHCA::clATH::Init(int type, unsigned int key) {
    switch (type) {
    case 0:Init0(); break;
    case 1:Init1(key); break;
    default:return false;
    }
    return true;
}
unsigned char *clHCA::clATH::GetTable(void) {
    return _table;
}
void clHCA::clATH::Init0(void) {
    memset(_table, 0, sizeof(_table));
}
void clHCA::clATH::Init1(unsigned int key) {
    static unsigned char list[] = {
        0x78,0x5F,0x56,0x51,0x4E,0x4C,0x4B,0x49,0x48,0x48,0x47,0x46,0x46,0x45,0x45,0x45,
        0x44,0x44,0x44,0x44,0x43,0x43,0x43,0x43,0x43,0x43,0x42,0x42,0x42,0x42,0x42,0x42,
        0x42,0x42,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x40,0x40,0x40,0x40,
        0x40,0x40,0x40,0x40,0x40,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,
        0x3F,0x3F,0x3F,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,
        0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,
        0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,
        0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3B,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,
        0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3F,
        0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,0x3F,
        0x3F,0x3F,0x3F,0x3F,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,
        0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x41,0x41,0x41,0x41,0x41,0x41,0x41,
        0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,
        0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,
        0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x43,0x43,0x43,
        0x43,0x43,0x43,0x43,0x43,0x43,0x43,0x43,0x43,0x43,0x43,0x43,0x43,0x43,0x44,0x44,
        0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x45,0x45,0x45,0x45,
        0x45,0x45,0x45,0x45,0x45,0x45,0x45,0x45,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,
        0x46,0x46,0x47,0x47,0x47,0x47,0x47,0x47,0x47,0x47,0x47,0x47,0x48,0x48,0x48,0x48,
        0x48,0x48,0x48,0x48,0x49,0x49,0x49,0x49,0x49,0x49,0x49,0x49,0x4A,0x4A,0x4A,0x4A,
        0x4A,0x4A,0x4A,0x4A,0x4B,0x4B,0x4B,0x4B,0x4B,0x4B,0x4B,0x4C,0x4C,0x4C,0x4C,0x4C,
        0x4C,0x4D,0x4D,0x4D,0x4D,0x4D,0x4D,0x4E,0x4E,0x4E,0x4E,0x4E,0x4E,0x4F,0x4F,0x4F,
        0x4F,0x4F,0x4F,0x50,0x50,0x50,0x50,0x50,0x51,0x51,0x51,0x51,0x51,0x52,0x52,0x52,
        0x52,0x52,0x53,0x53,0x53,0x53,0x54,0x54,0x54,0x54,0x54,0x55,0x55,0x55,0x55,0x56,
        0x56,0x56,0x56,0x57,0x57,0x57,0x57,0x57,0x58,0x58,0x58,0x59,0x59,0x59,0x59,0x5A,
        0x5A,0x5A,0x5A,0x5B,0x5B,0x5B,0x5B,0x5C,0x5C,0x5C,0x5D,0x5D,0x5D,0x5D,0x5E,0x5E,
        0x5E,0x5F,0x5F,0x5F,0x60,0x60,0x60,0x61,0x61,0x61,0x61,0x62,0x62,0x62,0x63,0x63,
        0x63,0x64,0x64,0x64,0x65,0x65,0x66,0x66,0x66,0x67,0x67,0x67,0x68,0x68,0x68,0x69,
        0x69,0x6A,0x6A,0x6A,0x6B,0x6B,0x6B,0x6C,0x6C,0x6D,0x6D,0x6D,0x6E,0x6E,0x6F,0x6F,
        0x70,0x70,0x70,0x71,0x71,0x72,0x72,0x73,0x73,0x73,0x74,0x74,0x75,0x75,0x76,0x76,
        0x77,0x77,0x78,0x78,0x78,0x79,0x79,0x7A,0x7A,0x7B,0x7B,0x7C,0x7C,0x7D,0x7D,0x7E,
        0x7E,0x7F,0x7F,0x80,0x80,0x81,0x81,0x82,0x83,0x83,0x84,0x84,0x85,0x85,0x86,0x86,
        0x87,0x88,0x88,0x89,0x89,0x8A,0x8A,0x8B,0x8C,0x8C,0x8D,0x8D,0x8E,0x8F,0x8F,0x90,
        0x90,0x91,0x92,0x92,0x93,0x94,0x94,0x95,0x95,0x96,0x97,0x97,0x98,0x99,0x99,0x9A,
        0x9B,0x9B,0x9C,0x9D,0x9D,0x9E,0x9F,0xA0,0xA0,0xA1,0xA2,0xA2,0xA3,0xA4,0xA5,0xA5,
        0xA6,0xA7,0xA7,0xA8,0xA9,0xAA,0xAA,0xAB,0xAC,0xAD,0xAE,0xAE,0xAF,0xB0,0xB1,0xB1,
        0xB2,0xB3,0xB4,0xB5,0xB6,0xB6,0xB7,0xB8,0xB9,0xBA,0xBA,0xBB,0xBC,0xBD,0xBE,0xBF,
        0xC0,0xC1,0xC1,0xC2,0xC3,0xC4,0xC5,0xC6,0xC7,0xC8,0xC9,0xC9,0xCA,0xCB,0xCC,0xCD,
        0xCE,0xCF,0xD0,0xD1,0xD2,0xD3,0xD4,0xD5,0xD6,0xD7,0xD8,0xD9,0xDA,0xDB,0xDC,0xDD,
        0xDE,0xDF,0xE0,0xE1,0xE2,0xE3,0xE4,0xE5,0xE6,0xE7,0xE8,0xE9,0xEA,0xEB,0xED,0xEE,
        0xEF,0xF0,0xF1,0xF2,0xF3,0xF4,0xF5,0xF7,0xF8,0xF9,0xFA,0xFB,0xFC,0xFD,0xFF,0xFF,
    };
    for (unsigned int i = 0, v = 0; i<0x80; i++, v += key) {
        unsigned int index = v >> 13;
        if (index >= 0x28E) {
            memset(&_table[i], 0xFF, 0x80 - i);
            break;
        }
        _table[i] = list[index];
    }
}

//--------------------------------------------------
// 暗号化テーブル
//--------------------------------------------------
clHCA::clCipher::clCipher() { Init0(); }
bool clHCA::clCipher::Init(int type, unsigned int key1, unsigned int key2) {
    if (type == 56 && !(key1 | key2))type = 0; // 鍵0は暗号化なし扱い (鍵無し暗号化(1)には影響しない)
    switch (type) {
    case 0:Init0(); break;
    case 1:Init1(); break;
    case 56:Init56(key1, key2); break;
    default:return false;
    }
    return true;
}
void clHCA::clCipher::Mask(void *data, int size) {
    for (unsigned char *d = (unsigned char *)data; size>0; d++, size--)*d = _table[*d];
}
void clHCA::clCipher::Init0(void) {
    for (unsigned int i = 0; i<0x100; i++)_table[i] = i;
}
void clHCA::clCipher::Init1(void) {
    for (unsigned int i = 1, v = 0; i<0xFF; i++) {
        v = (v * 13 + 11) & 0xFF;
        if (v == 0 || v == 0xFF)v = (v * 13 + 11) & 0xFF;
        _table[i] = v;
    }
    _table[0] = 0;
    _table[0xFF] = 0xFF;
}
void clHCA::clCipher::Init56(unsigned int key1, unsigned int key2) {

    // テーブル1を生成
    unsigned char t1[8];
    if (!key1)key2--;
    key1--;
    for (unsigned int i = 0; i<7; i++) {
        t1[i] = key1;
        key1 = (key1 >> 8) | (key2 << 24);
        key2 >>= 8;
    }

    // テーブル2
    unsigned char t2[0x10] = {
        t1[1], static_cast<unsigned char>(t1[1] ^ t1[6]),
        static_cast<unsigned char>(t1[2] ^ t1[3]),t1[2],
        static_cast<unsigned char>(t1[2] ^ t1[1]),static_cast<unsigned char>(t1[3] ^ t1[4]),
        t1[3],static_cast<unsigned char>(t1[3] ^ t1[2]),
        static_cast<unsigned char>(t1[4] ^ t1[5]),t1[4],
        static_cast<unsigned char>(t1[4] ^ t1[3]),static_cast<unsigned char>(t1[5] ^ t1[6]),
        t1[5],static_cast<unsigned char>(t1[5] ^ t1[4]),
        static_cast<unsigned char>(t1[6] ^ t1[1]),t1[6],
    };

    // テーブル3
    unsigned char t3[0x100], t31[0x10], t32[0x10], *t = t3;
    Init56_CreateTable(t31, t1[0]);
    for (unsigned int i = 0; i<0x10; i++) {
        Init56_CreateTable(t32, t2[i]);
        unsigned char v = t31[i] << 4;
        for (unsigned int j = 0; j<0x10; j++) {
            *(t++) = v | t32[j];
        }
    }

    // CIPHテーブル
    t = &_table[1];
    for (unsigned int i = 0, v = 0; i<0x100; i++) {
        v = (v + 0x11) & 0xFF;
        unsigned char a = t3[v];
        if (a != 0 && a != 0xFF)*(t++) = a;
    }
    _table[0] = 0;
    _table[0xFF] = 0xFF;

}
void clHCA::clCipher::Init56_CreateTable(unsigned char *r, unsigned char key) {
    int mul = ((key & 1) << 3) | 5;
    int add = (key & 0xE) | 1;
    key >>= 4;
    for (unsigned int i = 0; i<0x10; i++) {
        key = (key*mul + add) & 0xF;
        *(r++) = key;
    }
}

//--------------------------------------------------
// データ
//--------------------------------------------------
clHCA::clData::clData(void *data, int size) :_data(new unsigned char[size + 1 + 8]), _size(size * 8 - 16), _bit(0)
{
    memcpy(_data + 1, data, size);
    memset(_data + 1 + size, 0, 8); // Decode2の64ビット先読み用の余白
}
clHCA::clData::~clData()
{
    delete[] _data;
}
int clHCA::clData::CheckBit(int bitSize) {
    int v = 0;
    if (bitSize <= _size - _bit)
    {
        static unsigned int mask[] = { 0xFFFFFF00,0xFFFF7F00,0xFFFF3F00,0xFFFF1F00,0xFFFF0F00,0xFFFF0700,0xFFFF0300,0xFFFF0100 };
        unsigned int *data = (unsigned int *)&_data[_bit >> 3];
        unsigned int shift_bits = _bit & 7;
        v = bswap(*data & mask[shift_bits]);
        v >>= 24 - shift_bits - bitSize;
    }
    return v;
}
int clHCA::clData::GetBit(int bitSize) {
    int v = CheckBit(bitSize);
    _bit += bitSize;
    return v;
}
void clHCA::clData::AddBit(int bitSize) {
    _bit += bitSize;
}
unsigned char *clHCA::clData::getData()
{
    return _data + 1;
}

//--------------------------------------------------
// デコード
//--------------------------------------------------
bool clHCA::Decode(void *data, unsigned int size, unsigned int address) {

    // チェック
    if (!(data))return false;

    // ヘッダ
    if (address == 0) {
        unsigned char *s = (unsigned char *)data;

        // サイズチェック
        if (size<sizeof(stHeader))return false;

        // HCA
        if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00414348) {
            stHeader *hca = (stHeader *)s; s += sizeof(stHeader);
            _version = bswap(hca->version);
            _dataOffset = bswap(hca->dataOffset);
            //if(!(_version<=0x200&&_version>0x101))return false; // バージョンチェック(無効)
            if (size<_dataOffset)return false;
            //if(CheckSum(hca,_dataOffset))return false; // ヘッダの破損チェック(ヘッダ改変を有効にするため破損チェック無効)
        }
        else {
            return false;
        }

        // fmt
        if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00746D66) {
            stFormat *fmt = (stFormat *)s; s += sizeof(stFormat);
            _channelCount = fmt->channelCount;
            _samplingRate = bswap(fmt->samplingRate << 8);
            _blockCount = bswap(fmt->blockCount);
            _muteHeader = bswap(fmt->muteHeader);
            _muteFooter = bswap(fmt->muteFooter);
            if (!(_channelCount >= 1 && _channelCount <= 16))return false;
            if (!(_samplingRate >= 1 && _samplingRate <= 0x7FFFFF))return false;
        }
        else {
            return false;
        }

        // comp
        if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x706D6F63) {
            stCompress *comp = (stCompress *)s; s += sizeof(stCompress);
            _blockSize = bswap(comp->blockSize);
            _comp_r01 = comp->r01;
            _comp_r02 = comp->r02;
            _comp_r03 = comp->r03;
            _comp_r04 = comp->r04;
            _comp_r05 = comp->r05;
            _comp_r06 = comp->r06;
            _comp_r07 = comp->r07;
            _comp_r08 = comp->r08;
            _ms_stereo = comp->reserve1;
            if (!((_blockSize >= 8 && _blockSize <= 0xFFFF) || (_blockSize == 0)))return false;
        }

        // dec
        else if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00636564) {
            stDecode *dec = (stDecode *)s; s += sizeof(stDecode);
            _blockSize = bswap(dec->blockSize);
            _comp_r01 = dec->r01;
            _comp_r02 = dec->r02;
            _comp_r03 = dec->r04;
            _comp_r04 = dec->r03;
            _comp_r05 = dec->count1 + 1;
            _comp_r06 = ((dec->enableCount2) ? dec->count2 : dec->count1) + 1;
            _comp_r07 = _comp_r05 - _comp_r06;
            _comp_r08 = 0;
            _ms_stereo = 0;
            if (!((_blockSize >= 8 && _blockSize <= 0xFFFF) || (_blockSize == 0)))return false;
            if (!_comp_r03)_comp_r03 = 1;
        }
        else {
            return false;
        }

        // vbr
        if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00726276) {
            stVBR *vbr = (stVBR *)s; s += sizeof(stVBR);
            _vbr_r01 = bswap(vbr->r01);
            _vbr_r02 = bswap(vbr->r02);
            if (!(_blockSize == 0 && _vbr_r01 > 8 && _vbr_r01 <= 0x1FF))return false;
        }
        else {
            _vbr_r01 = 0;
            _vbr_r02 = 0;
            if (_blockSize == 0)return false; // VBRにはvbrチャンクが必要
        }

        // ath
        if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00687461) {
            stATH *ath = (stATH *)s; s += 6;//s+=sizeof(stATH);
            _ath_type = bswap(ath->type);
        }
        else {
            _ath_type = (_version<0x200) ? 1 : 0;//v1.3ではデフォルト値が1になってたが、v2.0からATHテーブルが廃止されてるみたいなので0に
        }

        // loop
        if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x706F6F6C) {
            stLoop *loop = (stLoop *)s; s += sizeof(stLoop);
            _loopStart = bswap(loop->start);
            _loopEnd = bswap(loop->end);
            _loopCount = bswap(loop->count);
            _loop_r01 = bswap(loop->r01);
            _loopFlg = true;
            if (!(_loopStart <= _loopEnd && _loopEnd<_blockCount))return false;
        }
        else {
            _loopStart = 0;
            _loopEnd = 0;
            _loopCount = 0;
            _loop_r01 = 0x400;
            _loopFlg = false;
        }

        // ciph
        if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x68706963) {
            stCipher *ciph = (stCipher *)s; s += 6;//s+=sizeof(stCipher);
            _ciph_type = bswap(ciph->type);
            if (!(_ciph_type == 0 || _ciph_type == 1 || _ciph_type == 0x38))return false;
        }
        else {
            _ciph_type = 0;
        }

        // rva
        if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x00617672) {
            stRVA *rva = (stRVA *)s; s += sizeof(stRVA);
            _rva_volume = bswap(rva->volume);
        }
        else {
            _rva_volume = 1;
        }

        // comm
        if ((*(unsigned int *)s & 0x7F7F7F7F) == 0x6D6D6F63) {
            stComment *comm = (stComment *)s; s += 5;//s+=sizeof(stComment);
            _comm_len = comm->len;
            _comm_comment = (char *)s;
        }
        else {
            _comm_len = 0;
            _comm_comment = NULL;
        }

        // 初期化
        if (!_ath.Init(_ath_type, _samplingRate))return false;
        if (!_cipher.Init(_ciph_type, _ciph_key1, _ciph_key2))return false;

        // 値チェック(ヘッダの改変ミスによるエラーを回避するため)
        if (!_comp_r03)_comp_r03 = 1;//0での除算を防ぐため

        // 分解能: v2.0以前は1～15固定、v3.0から最小分解能0(ノイズ補間)等を許可
        if (_version < HCA_VERSION_V300) {
            if (!(_comp_r01 == 1 && _comp_r02 == 15))return false;
        }
        else {
            if (!(_comp_r01 <= _comp_r02 && _comp_r02 <= 15))return false;
        }

        // バンド数チェック (不正な値による配列外アクセスを防ぐ)
        if (_comp_r03 > _channelCount)return false;
        if (_comp_r05 > 0x80 || _comp_r05 == 0)return false;
        if (_comp_r06 + _comp_r07 > _comp_r05 || _comp_r06 + _comp_r07 == 0)return false;
        if (_comp_r07 > _comp_r06)return false;
        if (_comp_r08 > 0x80)return false;

        // HFRグループ数
        _comp_r09 = ceil2(_comp_r05 - (_comp_r06 + _comp_r07), _comp_r08);

        return true;
    }

    return false;
}

bool clHCA::PrepDecode(stChannel* channels)
{
    // 分解能・バンド数はヘッダ解析(Decode)で検証済み
    char r[0x10]; memset(r, 0, sizeof(r));
    unsigned int b = _channelCount / _comp_r03;
    if (_comp_r07&&b>1) {
        char *c = r;
        for (unsigned int i = 0; i<_comp_r03; ++i, c += b) {
            switch (b) {
            case 2:c[0] = 1; c[1] = 2; break;
            case 3:c[0] = 1; c[1] = 2; break;
            case 4:c[0] = 1; c[1] = 2; if (_comp_r04 == 0) { c[2] = 1; c[3] = 2; }break;
            case 5:c[0] = 1; c[1] = 2; if (_comp_r04 <= 2) { c[3] = 1; c[4] = 2; }break;
            case 6:c[0] = 1; c[1] = 2; c[4] = 1; c[5] = 2; break;
            case 7:c[0] = 1; c[1] = 2; c[4] = 1; c[5] = 2; break;
            case 8:c[0] = 1; c[1] = 2; c[4] = 1; c[5] = 2; c[6] = 1; c[7] = 2; break;
            }
        }
    }
    for (unsigned int i = 0; i < _channelCount; ++i)
    {
        channels[i].type = r[i % _channelCount];
        channels[i].value3 = &channels[i].value[_comp_r06 + _comp_r07];
        channels[i].count = _comp_r06 + ((r[i % _channelCount] != 2) ? _comp_r07 : 0);
        channels[i].noiseCount = 0;
        channels[i].validCount = 0;
    }
    return true;
}

//--------------------------------------------------
// v3.02: アンビソニックスではノイズ補間/HFRは先頭チャンネルのみ
//--------------------------------------------------
unsigned int clHCA::HfrChannelCount() const
{
    return (_comp_r04 & HCA_CHANNEL_CONFIG_AMBISONICS) ? 1 : _channelCount;
}

//--------------------------------------------------
// フレーム位置の索引を作成
//   CBR: 固定サイズ
//   VBR: フレームは同期ワード0xFFFFで始まり、CRC16(フレーム全体)==0で終わる。
//        各フレームの終端を、CRCが0になり次の同期ワードが続く位置として探す。
//--------------------------------------------------
bool clHCA::BuildFrameIndex(const unsigned char *data, size_t size)
{
    _frameOffsets.assign(_blockCount + 1, 0);
    if (_blockSize) {
        if ((size_t)_blockCount * _blockSize > size)return false;
        for (unsigned int i = 0; i <= _blockCount; ++i) _frameOffsets[i] = i * _blockSize;
        return true;
    }

    // VBR: the vbr chunk's max frame size is used as a hint only; the search is bounded by
    // the HCA frame size limit so that a too-small hint doesn't reject the file.
    size_t pos = 0;
    for (unsigned int i = 0; i < _blockCount; ++i) {
        if (pos + 8 > size || data[pos] != 0xFF || data[pos + 1] != 0xFF)return false;
        _frameOffsets[i] = (unsigned int)pos;
        const bool last = (i + 1 == _blockCount);
        size_t limit = size - pos;
        if (limit > 0xFFFF) limit = 0xFFFF;
        size_t frameSize = 0;
        unsigned short crc = 0;
        for (size_t len = 1; len <= limit; ++len) {
            crc = CheckSum((void *)(data + pos + len - 1), 1, crc);
            if (len < 8 || crc != 0)continue;
            size_t next = pos + len;
            if (last || (next + 1 < size && data[next] == 0xFF && data[next + 1] == 0xFF)) {
                frameSize = len;
                break;
            }
        }
        if (!frameSize)return false;
        pos += frameSize;
    }
    _frameOffsets[_blockCount] = (unsigned int)pos;
    return true;
}

//--------------------------------------------------
// v3.0 ノイズ補間の乱数状態をブロックごとに事前計算
//   乱数はファイル先頭から全チャンネル・全サブフレームで連続して進むため、
//   マルチスレッドで任意のブロックからデコードできるよう開始状態を記録する。
//   乱数の進み方はスケール情報(Decode1)だけで決まるので、スペクトル復号は不要。
//--------------------------------------------------
void clHCA::BuildNoiseSeeds()
{
    _blockRandom.clear();
    if (_comp_r01 != 0)return; // 最小分解能が1以上ならノイズ補間は行われない

    _blockRandom.resize(_blockCount);
    std::vector<stChannel> channels(_channelCount);
    PrepDecode(channels.data());
    const unsigned int hfrChannels = HfrChannelCount();
    unsigned int random = 1;
    for (unsigned int b = 0; b < _blockCount; ++b) {
        _blockRandom[b] = random;
        const unsigned int frameSize = _frameOffsets[b + 1] - _frameOffsets[b];
        clData d(hcafileptr + _frameOffsets[b], frameSize);
        _cipher.Mask(d.getData(), frameSize);
        if (d.GetBit(16) != 0xFFFF)continue; // AsyncDecodeでも飛ばされるブロック
        int a = (d.GetBit(9) << 8) - d.GetBit(7);
        unsigned int steps = 0;
        for (unsigned int i = 0; i < _channelCount; ++i) channels[i].Decode1(&d, _comp_r09, a, _ath.GetTable(), _version, _comp_r01, _comp_r02);
        for (unsigned int i = 0; i < hfrChannels; ++i) steps += channels[i].NoiseSteps(_comp_r01, _ms_stereo);
        for (unsigned int i = 0; i < steps * 8; ++i) random = 0x343FD * random + 0x269EC3;
    }
}

//--------------------------------------------------
// デコード第一段階
//   ベースデータの読み込み
//--------------------------------------------------
//   a: HFRグループ数, b: ノイズレベル, minRes/maxRes: 分解能の範囲 (v2.0以前は1/15)
void clHCA::stChannel::Decode1(clData *data, unsigned int a, int b, unsigned char *ath, unsigned int version, unsigned int minRes, unsigned int maxRes) {
    static unsigned char scalelist[] = {
        // v2.0
        0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,0x0D,0x0D,
        0x0D,0x0D,0x0D,0x0D,0x0C,0x0C,0x0C,0x0C,
        0x0C,0x0C,0x0B,0x0B,0x0B,0x0B,0x0B,0x0B,
        0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x09,
        0x09,0x09,0x09,0x09,0x09,0x08,0x08,0x08,
        0x08,0x08,0x08,0x07,0x06,0x06,0x05,0x04,
        0x04,0x04,0x03,0x03,0x03,0x02,0x02,0x02,
        0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        // v1.3
        //0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,0x0D,0x0D,
        //0x0D,0x0D,0x0D,0x0D,0x0C,0x0C,0x0C,0x0C,
        //0x0C,0x0C,0x0B,0x0B,0x0B,0x0B,0x0B,0x0B,
        //0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x09,
        //0x09,0x09,0x09,0x09,0x09,0x08,0x08,0x08,
        //0x08,0x08,0x08,0x07,0x06,0x06,0x05,0x04,
        //0x04,0x04,0x03,0x03,0x03,0x02,0x02,0x02,
        //0x02,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
    };
    static unsigned int valueInt[] = {
        0x342A8D26,0x34633F89,0x3497657D,0x34C9B9BE,0x35066491,0x353311C4,0x356E9910,0x359EF532,
        0x35D3CCF1,0x360D1ADF,0x363C034A,0x367A83B3,0x36A6E595,0x36DE60F5,0x371426FF,0x3745672A,
        0x37838359,0x37AF3B79,0x37E97C38,0x381B8D3A,0x384F4319,0x388A14D5,0x38B7FBF0,0x38F5257D,
        0x3923520F,0x39599D16,0x3990FA4D,0x39C12C4D,0x3A00B1ED,0x3A2B7A3A,0x3A647B6D,0x3A9837F0,
        0x3ACAD226,0x3B071F62,0x3B340AAF,0x3B6FE4BA,0x3B9FD228,0x3BD4F35B,0x3C0DDF04,0x3C3D08A4,
        0x3C7BDFED,0x3CA7CD94,0x3CDF9613,0x3D14F4F0,0x3D467991,0x3D843A29,0x3DB02F0E,0x3DEAC0C7,
        0x3E1C6573,0x3E506334,0x3E8AD4C6,0x3EB8FBAF,0x3EF67A41,0x3F243516,0x3F5ACB94,0x3F91C3D3,
        0x3FC238D2,0x400164D2,0x402C6897,0x4065B907,0x40990B88,0x40CBEC15,0x4107DB35,0x413504F3,
    };
    static unsigned int scaleInt[] = {
        0x00000000,0x3F2AAAAB,0x3ECCCCCD,0x3E924925,0x3E638E39,0x3E3A2E8C,0x3E1D89D9,0x3E088889,
        0x3D842108,0x3D020821,0x3C810204,0x3C008081,0x3B804020,0x3B002008,0x3A801002,0x3A000801,
    };
    static float *valueFloat = (float *)valueInt;
    static float *scaleFloat = (float *)scaleInt;
    const bool v3 = version >= HCA_VERSION_V300;

    // スケールファクタ
    // v3.0: HFRグループのスケールも続けて読む (value3 == &value[count] に格納される)
    unsigned int sfCount = count;
    if (v3 && type != 2 && a > 0) sfCount += a;
    if (sfCount > 0x80) sfCount = 0x80;
    int v = data->GetBit(3);
    if (v >= 6) {
        for (unsigned int i = 0; i < sfCount; i++)value[i] = data->GetBit(6);
    }
    else if (v) {
        int v1 = data->GetBit(6), v2 = (1 << v) - 1, v3d = v2 >> 1, v4;
        value[0] = v1;
        for (unsigned int i = 1; i < sfCount; i++) {
            v4 = data->GetBit(v);
            if (v4 != v2) { v1 = (v1 + v4 - v3d) & 0x3F; } // 6ビットに制限 (v3.0ライブラリと同じ。不正な鍵での範囲外参照も防ぐ)
            else { v1 = data->GetBit(6); }
            value[i] = v1;
        }
    }
    else {
        memset(value, 0, 0x80);
    }

    if (type == 2) {
        // インテンシティステレオ
        v = data->CheckBit(4);
        if (!v3) {
            value2[0] = v;
            if (v < 15)for (int i = 0; i < 8; i++)value2[i] = data->GetBit(4);
        }
        else if (v < 15) {
            // v3.0: 差分符号化 (deltaBits==3 は固定4ビット)
            data->AddBit(4);
            int deltaBits = data->GetBit(2);
            value2[0] = v;
            if (deltaBits == 3) {
                for (int i = 1; i < 8; i++)value2[i] = data->GetBit(4);
            }
            else {
                int bmax = (2 << deltaBits) - 1;
                int bits = deltaBits + 1;
                for (int i = 1; i < 8; i++) {
                    int delta = data->GetBit(bits);
                    if (delta == bmax) v = data->GetBit(4);
                    else v = v - (bmax >> 1) + delta;
                    v = clamp(v, 0, 15); // 本来は不正値 (テーブル範囲外参照を防ぐ)
                    value2[i] = v;
                }
            }
        }
        else {
            data->AddBit(4);
            for (int i = 0; i < 8; i++)value2[i] = 7;
        }
    }
    else if (!v3) {
        // v2.0: HFRグループのスケール
        for (unsigned int i = 0; i < a; i++)value3[i] = data->GetBit(6);
    }

    // 分解能
    noiseCount = 0;
    validCount = 0;
    for (unsigned int i = 0; i < count; i++) {
        v = value[i];
        if (v) {
            v = ath[i] + ((b + i) >> 8) - ((v * 5) >> 1) + 1;
            if (v < 0)v = 15;
            else if (v <= 56)v = scalelist[v];
            else if (v <= 65)v = 1;
            else v = 0;
            // v3.0: 最小/最大分解能で制限 (v2.0以前は1/15固定なので従来と同じ結果)
            if (v > (int)maxRes)v = maxRes;
            else if (v < (int)minRes)v = minRes;
            if (v < 1) noises[noiseCount++] = i;
            else noises[0x80 - 1 - validCount++] = i;
        }
        scale[i] = v;
    }
    memset(&scale[count], 0, 0x80 - count);
    for (unsigned int i = 0; i < count; i++)base[i] = valueFloat[value[i]] * scaleFloat[scale[i]];
}

//--------------------------------------------------
// デコード第二段階
//   ブロックデータの読み込み
//--------------------------------------------------
void clHCA::stChannel::Decode2(clData *data) {
    static char list1[] = {
        0,2,3,3,4,4,4,4,5,6,7,8,9,10,11,12,
    };
    static char list2[] = {
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        1,1,2,2,0,0,0,0,0,0,0,0,0,0,0,0,
        2,2,2,2,2,2,3,3,0,0,0,0,0,0,0,0,
        2,2,3,3,3,3,3,3,0,0,0,0,0,0,0,0,
        3,3,3,3,3,3,3,3,3,3,3,3,3,3,4,4,
        3,3,3,3,3,3,3,3,3,3,4,4,4,4,4,4,
        3,3,3,3,3,3,4,4,4,4,4,4,4,4,4,4,
        3,3,4,4,4,4,4,4,4,4,4,4,4,4,4,4,
    };
    static float list3[] = {
        +0,+0,+0,+0,+0,+0,+0,+0,+0,+0,+0,+0,+0,+0,+0,+0,
        +0,+0,+1,-1,+0,+0,+0,+0,+0,+0,+0,+0,+0,+0,+0,+0,
        +0,+0,+1,+1,-1,-1,+2,-2,+0,+0,+0,+0,+0,+0,+0,+0,
        +0,+0,+1,-1,+2,-2,+3,-3,+0,+0,+0,+0,+0,+0,+0,+0,
        +0,+0,+1,+1,-1,-1,+2,+2,-2,-2,+3,+3,-3,-3,+4,-4,
        +0,+0,+1,+1,-1,-1,+2,+2,-2,-2,+3,-3,+4,-4,+5,-5,
        +0,+0,+1,+1,-1,-1,+2,-2,+3,-3,+4,-4,+5,-5,+6,-6,
        +0,+0,+1,-1,+2,-2,+3,-3,+4,-4,+5,-5,+6,-6,+7,-7,
    };
    // ビット読み込みはclData::GetBitと同じ結果になるが、64ビットのキャッシュをレジスタに置く。
    // 読み込みはキャッシュのシフトだけで済み、メモリからの読み込みは数係数に1回になる。
    // (係数ごとの読み込み位置が前の係数に依存するため、この依存の連鎖の長さが速度を決める)
    //   cache: 位置bitから始まるビットを左詰め, avail: cache内の有効ビット数
    //   size(フレーム末尾のCRCを除く)を超える読み込みは従来どおり0を返す
    const unsigned char *const buf = data->_data + 1;
    const int size = data->_size;
    int bit = data->_bit;
    unsigned long long cache = 0;
    int avail = 0;
    const unsigned int n = count;
    for (unsigned int i = 0; i<n; ++i) {
        unsigned int s = scale[i];
        int bitSize = list1[s];
        if (avail < 12) { // 最大読み込みビット数は12
            if (bit < size) { // bit < size なら8バイト読んでもバッファ(+8バイトの余白)内
                unsigned long long w;
                memcpy(&w, buf + (bit >> 3), 8);
                cache = bswap(w) << (bit & 7);
                avail = 64 - (bit & 7);
            }
            else {
                cache = 0;
                avail = 64;
            }
        }
        unsigned int v = (bitSize <= size - bit) ? (unsigned int)((cache >> 1) >> (63 - bitSize)) : 0;
        int used;
        float f;
        if (s & 0xFFFFFFF8) {
            int v2 = v >> 1;
            int v3 = -v2; // Coerce MSVC to output cmove instead of je instruction
            f = (float)((v & 1) ? v3 : v2);
            used = bitSize - (v2 == 0); // 0は符号ビットなし
        }
        else {
            v += s << 4;
            used = list2[v];
            f = list3[v];
        }
        cache <<= used;
        avail -= used;
        bit += used;
        block[i] = base[i] * f;
    }
    data->_bit = bit;
    memset(&block[n], 0, sizeof(float)*(0x80 - n));
}

//--------------------------------------------------
// デコード第三段階
//   ブロックデータ修正その１ ※v2.0から追加
//--------------------------------------------------
// HFR/ノイズ補間用のスケール変換テーブル (先頭に0.0が1つ、インデックスは差分+63)
static const unsigned int scaleConversionInt[0x80] = {
    0x00000000,0x32A0B051,0x32D61B5E,0x330EA43A,0x333E0F68,0x337D3E0C,0x33A8B6D5,0x33E0CCDF,
    0x3415C3FF,0x34478D75,0x3484F1F6,0x34B123F6,0x34EC0719,0x351D3EDA,0x355184DF,0x358B95C2,
    0x35B9FCD2,0x35F7D0DF,0x36251958,0x365BFBB8,0x36928E72,0x36C346CD,0x370218AF,0x372D583F,
    0x3766F85B,0x3799E046,0x37CD078C,0x3808980F,0x38360094,0x38728177,0x38A18FAF,0x38D744FD,
    0x390F6A81,0x393F179A,0x397E9E11,0x39A9A15B,0x39E2055B,0x3A16942D,0x3A48A2D8,0x3A85AAC3,
    0x3AB21A32,0x3AED4F30,0x3B1E196E,0x3B52A81E,0x3B8C57CA,0x3BBAFF5B,0x3BF9295A,0x3C25FED7,
    0x3C5D2D82,0x3C935A2B,0x3CC4563F,0x3D02CD87,0x3D2E4934,0x3D68396A,0x3D9AB62B,0x3DCE248C,
    0x3E0955EE,0x3E36FD92,0x3E73D290,0x3EA27043,0x3ED87039,0x3F1031DC,0x3F40213B,0x3F800000,
    0x3FAA8D26,0x3FE33F89,0x4017657D,0x4049B9BE,0x40866491,0x40B311C4,0x40EE9910,0x411EF532,
    0x4153CCF1,0x418D1ADF,0x41BC034A,0x41FA83B3,0x4226E595,0x425E60F5,0x429426FF,0x42C5672A,
    0x43038359,0x432F3B79,0x43697C38,0x439B8D3A,0x43CF4319,0x440A14D5,0x4437FBF0,0x4475257D,
    0x44A3520F,0x44D99D16,0x4510FA4D,0x45412C4D,0x4580B1ED,0x45AB7A3A,0x45E47B6D,0x461837F0,
    0x464AD226,0x46871F62,0x46B40AAF,0x46EFE4BA,0x471FD228,0x4754F35B,0x478DDF04,0x47BD08A4,
    0x47FBDFED,0x4827CD94,0x485F9613,0x4894F4F0,0x48C67991,0x49043A29,0x49302F0E,0x496AC0C7,
    0x499C6573,0x49D06334,0x4A0AD4C6,0x4A38FBAF,0x4A767A41,0x4AA43516,0x4ADACB94,0x4B11C3D3,
    0x4B4238D2,0x4B8164D2,0x4BAC6897,0x4BE5B907,0x4C190B88,0x4C4BEC15,0x00000000,0x00000000,
};
static const float *scaleConversion = (const float *)scaleConversionInt;

//--------------------------------------------------
// ノイズ補間 ※v3.0から (最小分解能0のとき)
//   分解能0のバンドを、符号化されたバンドから疑似乱数で選んで補間
//--------------------------------------------------
unsigned int clHCA::stChannel::NoiseSteps(unsigned int minRes, unsigned int msStereo) const {
    if (minRes > 0 || validCount == 0 || noiseCount == 0)return 0;
    if (msStereo && type != 1)return 0;
    return noiseCount;
}
void clHCA::stChannel::DecodeNoise(unsigned int minRes, unsigned int msStereo, unsigned int &random) {
    unsigned int n = NoiseSteps(minRes, msStereo);
    for (unsigned int i = 0; i < n; i++) {
        random = 0x343FD * random + 0x269EC3;
        unsigned int r = (random >> 16) & 0x7FFF;
        unsigned int target = noises[i];
        unsigned int source = noises[0x80 - validCount + ((r * validCount) >> 15)];
        int sc = value[target] - value[source] + 62;
        if (sc < 0)sc = 0;
        block[target] = scaleConversion[sc] * block[source];
    }
}

//   a: HFRグループ数, b: グループあたりのバンド数, c: 開始バンド, d: 全バンド数
void clHCA::stChannel::Decode3(unsigned int a, unsigned int b, unsigned int c, unsigned int d, unsigned int version) {
    // HFRグループが0でもb>0なら、下の block[high - 1] = 0 で最上位の符号化バンドが0になる (CRIライブラリ/vgmstreamと同じ)
    if (type == 2 || b == 0)return;
    // v3.0: 低域側のコピー元はグループ数の半分まで下がり、その後は上がる (v2.0は常に下がる)
    const unsigned int limit = (version >= HCA_VERSION_V300) ? (a >> 1) : a;
    int high = c, low = (int)c - 1;
    for (unsigned int i = 0; i < a; ++i) {
        const int step = (i < limit) ? -1 : 1;
        for (unsigned int j = 0; j < b; ++j) {
            if (high >= (int)d || low < 0)break;
            int sc = value3[i] - value[low] + 63;
            if (sc < 0)sc = 0;
            block[high++] = scaleConversion[sc] * block[low];
            low += step;
        }
    }
    block[high - 1] = 0;
}

//--------------------------------------------------
// デコード第四段階
//   ブロックデータ修正その２
//--------------------------------------------------
//   a: ステレオバンド数(全-基本), b: 基本バンド数, c: ステレオバンド数, msStereo: M/Sステレオ(v3.0)
void clHCA::stChannel::Decode4(int index, unsigned int a, unsigned int b, unsigned int c, unsigned int msStereo) {
    if (type == 1 && c) {
        static unsigned int listInt[] = {
            0x40000000,0x3FEDB6DB,0x3FDB6DB7,0x3FC92492,0x3FB6DB6E,0x3FA49249,0x3F924925,0x3F800000,
            0x3F5B6DB7,0x3F36DB6E,0x3F124925,0x3EDB6DB7,0x3E924925,0x3E124925,0x00000000,0x00000000,
        };
        float f1 = ((float *)listInt)[this[1].value2[index]];
        float f2 = 2.0f - f1;
        float *s = &block[b];
        float *d = &this[1].block[b];
        for (unsigned int i = 0; i<a; i++) {
            *(d++) = *s*f2;
            const auto tmp = *s*f1;
            *(s++) = tmp;
        }

        // v3.0: M/Sステレオ (基本バンドを Mid/Side から L/R に戻す)
        if (msStereo) {
            const float ratio = 0.707106769084930419921875f; // 1/sqrt(2)
            float *l = block;
            float *r = this[1].block;
            for (unsigned int i = 0; i < b; i++) {
                float cl = (l[i] + r[i]) * ratio;
                float cr = (l[i] - r[i]) * ratio;
                l[i] = cl;
                r[i] = cr;
            }
        }
    }
}

//--------------------------------------------------
// デコード第五段階
//   波形データを生成
//--------------------------------------------------
void clHCA::stChannel::Decode5(float* wavebuffer, unsigned int channelCount, float volume) {
    static unsigned int list1Int[7][0x40] = {
        {
            0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,
            0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,
            0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,
            0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,
            0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,
            0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,
            0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,
            0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,0x3DA73D75,
        },{
            0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,
            0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,
            0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,
            0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,
            0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,
            0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,
            0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,
            0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,0x3F7B14BE,0x3F54DB31,
        },{
            0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,
            0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,
            0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,
            0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,
            0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,
            0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,
            0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,
            0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,0x3F7EC46D,0x3F74FA0B,0x3F61C598,0x3F45E403,
        },{
            0x3F7FB10F,0x3F7D3AAC,0x3F7853F8,0x3F710908,0x3F676BD8,0x3F5B941A,0x3F4D9F02,0x3F3DAEF9,
            0x3F7FB10F,0x3F7D3AAC,0x3F7853F8,0x3F710908,0x3F676BD8,0x3F5B941A,0x3F4D9F02,0x3F3DAEF9,
            0x3F7FB10F,0x3F7D3AAC,0x3F7853F8,0x3F710908,0x3F676BD8,0x3F5B941A,0x3F4D9F02,0x3F3DAEF9,
            0x3F7FB10F,0x3F7D3AAC,0x3F7853F8,0x3F710908,0x3F676BD8,0x3F5B941A,0x3F4D9F02,0x3F3DAEF9,
            0x3F7FB10F,0x3F7D3AAC,0x3F7853F8,0x3F710908,0x3F676BD8,0x3F5B941A,0x3F4D9F02,0x3F3DAEF9,
            0x3F7FB10F,0x3F7D3AAC,0x3F7853F8,0x3F710908,0x3F676BD8,0x3F5B941A,0x3F4D9F02,0x3F3DAEF9,
            0x3F7FB10F,0x3F7D3AAC,0x3F7853F8,0x3F710908,0x3F676BD8,0x3F5B941A,0x3F4D9F02,0x3F3DAEF9,
            0x3F7FB10F,0x3F7D3AAC,0x3F7853F8,0x3F710908,0x3F676BD8,0x3F5B941A,0x3F4D9F02,0x3F3DAEF9,
        },{
            0x3F7FEC43,0x3F7F4E6D,0x3F7E1324,0x3F7C3B28,0x3F79C79D,0x3F76BA07,0x3F731447,0x3F6ED89E,
            0x3F6A09A7,0x3F64AA59,0x3F5EBE05,0x3F584853,0x3F514D3D,0x3F49D112,0x3F41D870,0x3F396842,
            0x3F7FEC43,0x3F7F4E6D,0x3F7E1324,0x3F7C3B28,0x3F79C79D,0x3F76BA07,0x3F731447,0x3F6ED89E,
            0x3F6A09A7,0x3F64AA59,0x3F5EBE05,0x3F584853,0x3F514D3D,0x3F49D112,0x3F41D870,0x3F396842,
            0x3F7FEC43,0x3F7F4E6D,0x3F7E1324,0x3F7C3B28,0x3F79C79D,0x3F76BA07,0x3F731447,0x3F6ED89E,
            0x3F6A09A7,0x3F64AA59,0x3F5EBE05,0x3F584853,0x3F514D3D,0x3F49D112,0x3F41D870,0x3F396842,
            0x3F7FEC43,0x3F7F4E6D,0x3F7E1324,0x3F7C3B28,0x3F79C79D,0x3F76BA07,0x3F731447,0x3F6ED89E,
            0x3F6A09A7,0x3F64AA59,0x3F5EBE05,0x3F584853,0x3F514D3D,0x3F49D112,0x3F41D870,0x3F396842,
        },{
            0x3F7FFB11,0x3F7FD397,0x3F7F84AB,0x3F7F0E58,0x3F7E70B0,0x3F7DABCC,0x3F7CBFC9,0x3F7BACCD,
            0x3F7A7302,0x3F791298,0x3F778BC5,0x3F75DEC6,0x3F740BDD,0x3F721352,0x3F6FF573,0x3F6DB293,
            0x3F6B4B0C,0x3F68BF3C,0x3F660F88,0x3F633C5A,0x3F604621,0x3F5D2D53,0x3F59F26A,0x3F5695E5,
            0x3F531849,0x3F4F7A1F,0x3F4BBBF8,0x3F47DE65,0x3F43E200,0x3F3FC767,0x3F3B8F3B,0x3F373A23,
            0x3F7FFB11,0x3F7FD397,0x3F7F84AB,0x3F7F0E58,0x3F7E70B0,0x3F7DABCC,0x3F7CBFC9,0x3F7BACCD,
            0x3F7A7302,0x3F791298,0x3F778BC5,0x3F75DEC6,0x3F740BDD,0x3F721352,0x3F6FF573,0x3F6DB293,
            0x3F6B4B0C,0x3F68BF3C,0x3F660F88,0x3F633C5A,0x3F604621,0x3F5D2D53,0x3F59F26A,0x3F5695E5,
            0x3F531849,0x3F4F7A1F,0x3F4BBBF8,0x3F47DE65,0x3F43E200,0x3F3FC767,0x3F3B8F3B,0x3F373A23,
        },{
            0x3F7FFEC4,0x3F7FF4E6,0x3F7FE129,0x3F7FC38F,0x3F7F9C18,0x3F7F6AC7,0x3F7F2F9D,0x3F7EEA9D,
            0x3F7E9BC9,0x3F7E4323,0x3F7DE0B1,0x3F7D7474,0x3F7CFE73,0x3F7C7EB0,0x3F7BF531,0x3F7B61FC,
            0x3F7AC516,0x3F7A1E84,0x3F796E4E,0x3F78B47B,0x3F77F110,0x3F772417,0x3F764D97,0x3F756D97,
            0x3F748422,0x3F73913F,0x3F7294F8,0x3F718F57,0x3F708066,0x3F6F6830,0x3F6E46BE,0x3F6D1C1D,
            0x3F6BE858,0x3F6AAB7B,0x3F696591,0x3F6816A8,0x3F66BECC,0x3F655E0B,0x3F63F473,0x3F628210,
            0x3F6106F2,0x3F5F8327,0x3F5DF6BE,0x3F5C61C7,0x3F5AC450,0x3F591E6A,0x3F577026,0x3F55B993,
            0x3F53FAC3,0x3F5233C6,0x3F5064AF,0x3F4E8D90,0x3F4CAE79,0x3F4AC77F,0x3F48D8B3,0x3F46E22A,
            0x3F44E3F5,0x3F42DE29,0x3F40D0DA,0x3F3EBC1B,0x3F3CA003,0x3F3A7CA4,0x3F385216,0x3F36206C,
        }
    };
    static unsigned int list2Int[7][0x40] = {
        {
            0xBD0A8BD4,0x3D0A8BD4,0x3D0A8BD4,0xBD0A8BD4,0x3D0A8BD4,0xBD0A8BD4,0xBD0A8BD4,0x3D0A8BD4,
            0x3D0A8BD4,0xBD0A8BD4,0xBD0A8BD4,0x3D0A8BD4,0xBD0A8BD4,0x3D0A8BD4,0x3D0A8BD4,0xBD0A8BD4,
            0x3D0A8BD4,0xBD0A8BD4,0xBD0A8BD4,0x3D0A8BD4,0xBD0A8BD4,0x3D0A8BD4,0x3D0A8BD4,0xBD0A8BD4,
            0xBD0A8BD4,0x3D0A8BD4,0x3D0A8BD4,0xBD0A8BD4,0x3D0A8BD4,0xBD0A8BD4,0xBD0A8BD4,0x3D0A8BD4,
            0x3D0A8BD4,0xBD0A8BD4,0xBD0A8BD4,0x3D0A8BD4,0xBD0A8BD4,0x3D0A8BD4,0x3D0A8BD4,0xBD0A8BD4,
            0xBD0A8BD4,0x3D0A8BD4,0x3D0A8BD4,0xBD0A8BD4,0x3D0A8BD4,0xBD0A8BD4,0xBD0A8BD4,0x3D0A8BD4,
            0xBD0A8BD4,0x3D0A8BD4,0x3D0A8BD4,0xBD0A8BD4,0x3D0A8BD4,0xBD0A8BD4,0xBD0A8BD4,0x3D0A8BD4,
            0x3D0A8BD4,0xBD0A8BD4,0xBD0A8BD4,0x3D0A8BD4,0xBD0A8BD4,0x3D0A8BD4,0x3D0A8BD4,0xBD0A8BD4,
        },{
            0xBE47C5C2,0xBF0E39DA,0x3E47C5C2,0x3F0E39DA,0x3E47C5C2,0x3F0E39DA,0xBE47C5C2,0xBF0E39DA,
            0x3E47C5C2,0x3F0E39DA,0xBE47C5C2,0xBF0E39DA,0xBE47C5C2,0xBF0E39DA,0x3E47C5C2,0x3F0E39DA,
            0x3E47C5C2,0x3F0E39DA,0xBE47C5C2,0xBF0E39DA,0xBE47C5C2,0xBF0E39DA,0x3E47C5C2,0x3F0E39DA,
            0xBE47C5C2,0xBF0E39DA,0x3E47C5C2,0x3F0E39DA,0x3E47C5C2,0x3F0E39DA,0xBE47C5C2,0xBF0E39DA,
            0x3E47C5C2,0x3F0E39DA,0xBE47C5C2,0xBF0E39DA,0xBE47C5C2,0xBF0E39DA,0x3E47C5C2,0x3F0E39DA,
            0xBE47C5C2,0xBF0E39DA,0x3E47C5C2,0x3F0E39DA,0x3E47C5C2,0x3F0E39DA,0xBE47C5C2,0xBF0E39DA,
            0xBE47C5C2,0xBF0E39DA,0x3E47C5C2,0x3F0E39DA,0x3E47C5C2,0x3F0E39DA,0xBE47C5C2,0xBF0E39DA,
            0x3E47C5C2,0x3F0E39DA,0xBE47C5C2,0xBF0E39DA,0xBE47C5C2,0xBF0E39DA,0x3E47C5C2,0x3F0E39DA,
        },{
            0xBDC8BD36,0xBE94A031,0xBEF15AEA,0xBF226799,0x3DC8BD36,0x3E94A031,0x3EF15AEA,0x3F226799,
            0x3DC8BD36,0x3E94A031,0x3EF15AEA,0x3F226799,0xBDC8BD36,0xBE94A031,0xBEF15AEA,0xBF226799,
            0x3DC8BD36,0x3E94A031,0x3EF15AEA,0x3F226799,0xBDC8BD36,0xBE94A031,0xBEF15AEA,0xBF226799,
            0xBDC8BD36,0xBE94A031,0xBEF15AEA,0xBF226799,0x3DC8BD36,0x3E94A031,0x3EF15AEA,0x3F226799,
            0x3DC8BD36,0x3E94A031,0x3EF15AEA,0x3F226799,0xBDC8BD36,0xBE94A031,0xBEF15AEA,0xBF226799,
            0xBDC8BD36,0xBE94A031,0xBEF15AEA,0xBF226799,0x3DC8BD36,0x3E94A031,0x3EF15AEA,0x3F226799,
            0xBDC8BD36,0xBE94A031,0xBEF15AEA,0xBF226799,0x3DC8BD36,0x3E94A031,0x3EF15AEA,0x3F226799,
            0x3DC8BD36,0x3E94A031,0x3EF15AEA,0x3F226799,0xBDC8BD36,0xBE94A031,0xBEF15AEA,0xBF226799,
        },{
            0xBD48FB30,0xBE164083,0xBE78CFCC,0xBEAC7CD4,0xBEDAE880,0xBF039C3D,0xBF187FC0,0xBF2BEB4A,
            0x3D48FB30,0x3E164083,0x3E78CFCC,0x3EAC7CD4,0x3EDAE880,0x3F039C3D,0x3F187FC0,0x3F2BEB4A,
            0x3D48FB30,0x3E164083,0x3E78CFCC,0x3EAC7CD4,0x3EDAE880,0x3F039C3D,0x3F187FC0,0x3F2BEB4A,
            0xBD48FB30,0xBE164083,0xBE78CFCC,0xBEAC7CD4,0xBEDAE880,0xBF039C3D,0xBF187FC0,0xBF2BEB4A,
            0x3D48FB30,0x3E164083,0x3E78CFCC,0x3EAC7CD4,0x3EDAE880,0x3F039C3D,0x3F187FC0,0x3F2BEB4A,
            0xBD48FB30,0xBE164083,0xBE78CFCC,0xBEAC7CD4,0xBEDAE880,0xBF039C3D,0xBF187FC0,0xBF2BEB4A,
            0xBD48FB30,0xBE164083,0xBE78CFCC,0xBEAC7CD4,0xBEDAE880,0xBF039C3D,0xBF187FC0,0xBF2BEB4A,
            0x3D48FB30,0x3E164083,0x3E78CFCC,0x3EAC7CD4,0x3EDAE880,0x3F039C3D,0x3F187FC0,0x3F2BEB4A,
        },{
            0xBCC90AB0,0xBD96A905,0xBDFAB273,0xBE2F10A2,0xBE605C13,0xBE888E93,0xBEA09AE5,0xBEB8442A,
            0xBECF7BCA,0xBEE63375,0xBEFC5D27,0xBF08F59B,0xBF13682A,0xBF1D7FD1,0xBF273656,0xBF3085BB,
            0x3CC90AB0,0x3D96A905,0x3DFAB273,0x3E2F10A2,0x3E605C13,0x3E888E93,0x3EA09AE5,0x3EB8442A,
            0x3ECF7BCA,0x3EE63375,0x3EFC5D27,0x3F08F59B,0x3F13682A,0x3F1D7FD1,0x3F273656,0x3F3085BB,
            0x3CC90AB0,0x3D96A905,0x3DFAB273,0x3E2F10A2,0x3E605C13,0x3E888E93,0x3EA09AE5,0x3EB8442A,
            0x3ECF7BCA,0x3EE63375,0x3EFC5D27,0x3F08F59B,0x3F13682A,0x3F1D7FD1,0x3F273656,0x3F3085BB,
            0xBCC90AB0,0xBD96A905,0xBDFAB273,0xBE2F10A2,0xBE605C13,0xBE888E93,0xBEA09AE5,0xBEB8442A,
            0xBECF7BCA,0xBEE63375,0xBEFC5D27,0xBF08F59B,0xBF13682A,0xBF1D7FD1,0xBF273656,0xBF3085BB,
        },{
            0xBC490E90,0xBD16C32C,0xBD7B2B74,0xBDAFB680,0xBDE1BC2E,0xBE09CF86,0xBE22ABB6,0xBE3B6ECF,
            0xBE541501,0xBE6C9A7F,0xBE827DC0,0xBE8E9A22,0xBE9AA086,0xBEA68F12,0xBEB263EF,0xBEBE1D4A,
            0xBEC9B953,0xBED53641,0xBEE0924F,0xBEEBCBBB,0xBEF6E0CB,0xBF00E7E4,0xBF064B82,0xBF0B9A6B,
            0xBF10D3CD,0xBF15F6D9,0xBF1B02C6,0xBF1FF6CB,0xBF24D225,0xBF299415,0xBF2E3BDE,0xBF32C8C9,
            0x3C490E90,0x3D16C32C,0x3D7B2B74,0x3DAFB680,0x3DE1BC2E,0x3E09CF86,0x3E22ABB6,0x3E3B6ECF,
            0x3E541501,0x3E6C9A7F,0x3E827DC0,0x3E8E9A22,0x3E9AA086,0x3EA68F12,0x3EB263EF,0x3EBE1D4A,
            0x3EC9B953,0x3ED53641,0x3EE0924F,0x3EEBCBBB,0x3EF6E0CB,0x3F00E7E4,0x3F064B82,0x3F0B9A6B,
            0x3F10D3CD,0x3F15F6D9,0x3F1B02C6,0x3F1FF6CB,0x3F24D225,0x3F299415,0x3F2E3BDE,0x3F32C8C9,
        },{
            0xBBC90F88,0xBC96C9B6,0xBCFB49BA,0xBD2FE007,0xBD621469,0xBD8A200A,0xBDA3308C,0xBDBC3AC3,
            0xBDD53DB9,0xBDEE3876,0xBE039502,0xBE1008B7,0xBE1C76DE,0xBE28DEFC,0xBE354098,0xBE419B37,
            0xBE4DEE60,0xBE5A3997,0xBE667C66,0xBE72B651,0xBE7EE6E1,0xBE8586CE,0xBE8B9507,0xBE919DDD,
            0xBE97A117,0xBE9D9E78,0xBEA395C5,0xBEA986C4,0xBEAF713A,0xBEB554EC,0xBEBB31A0,0xBEC1071E,
            0xBEC6D529,0xBECC9B8B,0xBED25A09,0xBED8106B,0xBEDDBE79,0xBEE363FA,0xBEE900B7,0xBEEE9479,
            0xBEF41F07,0xBEF9A02D,0xBEFF17B2,0xBF0242B1,0xBF04F484,0xBF07A136,0xBF0A48AD,0xBF0CEAD0,
            0xBF0F8784,0xBF121EB0,0xBF14B039,0xBF173C07,0xBF19C200,0xBF1C420C,0xBF1EBC12,0xBF212FF9,
            0xBF239DA9,0xBF26050A,0xBF286605,0xBF2AC082,0xBF2D1469,0xBF2F61A5,0xBF31A81D,0xBF33E7BC,
        }
    };
    static unsigned int list3Int[2][0x40] = {
        {
            0x3A3504F0,0x3B0183B8,0x3B70C538,0x3BBB9268,0x3C04A809,0x3C308200,0x3C61284C,0x3C8B3F17,
            0x3CA83992,0x3CC77FBD,0x3CE91110,0x3D0677CD,0x3D198FC4,0x3D2DD35C,0x3D434643,0x3D59ECC1,
            0x3D71CBA8,0x3D85741E,0x3D92A413,0x3DA078B4,0x3DAEF522,0x3DBE1C9E,0x3DCDF27B,0x3DDE7A1D,
            0x3DEFB6ED,0x3E00D62B,0x3E0A2EDA,0x3E13E72A,0x3E1E00B1,0x3E287CF2,0x3E335D55,0x3E3EA321,
            0x3E4A4F75,0x3E56633F,0x3E62DF37,0x3E6FC3D1,0x3E7D1138,0x3E8563A2,0x3E8C72B7,0x3E93B561,
            0x3E9B2AEF,0x3EA2D26F,0x3EAAAAAB,0x3EB2B222,0x3EBAE706,0x3EC34737,0x3ECBD03D,0x3ED47F46,
            0x3EDD5128,0x3EE6425C,0x3EEF4EFF,0x3EF872D7,0x3F00D4A9,0x3F0576CA,0x3F0A1D3B,0x3F0EC548,
            0x3F136C25,0x3F180EF2,0x3F1CAAC2,0x3F213CA2,0x3F25C1A5,0x3F2A36E7,0x3F2E9998,0x3F32E705,
        },{
            0xBF371C9E,0xBF3B37FE,0xBF3F36F2,0xBF431780,0xBF46D7E6,0xBF4A76A4,0xBF4DF27C,0xBF514A6F,
            0xBF547DC5,0xBF578C03,0xBF5A74EE,0xBF5D3887,0xBF5FD707,0xBF6250DA,0xBF64A699,0xBF66D908,
            0xBF68E90E,0xBF6AD7B1,0xBF6CA611,0xBF6E5562,0xBF6FE6E7,0xBF715BEF,0xBF72B5D1,0xBF73F5E6,
            0xBF751D89,0xBF762E13,0xBF7728D7,0xBF780F20,0xBF78E234,0xBF79A34C,0xBF7A5397,0xBF7AF439,
            0xBF7B8648,0xBF7C0ACE,0xBF7C82C8,0xBF7CEF26,0xBF7D50CB,0xBF7DA88E,0xBF7DF737,0xBF7E3D86,
            0xBF7E7C2A,0xBF7EB3CC,0xBF7EE507,0xBF7F106C,0xBF7F3683,0xBF7F57CA,0xBF7F74B6,0xBF7F8DB6,
            0xBF7FA32E,0xBF7FB57B,0xBF7FC4F6,0xBF7FD1ED,0xBF7FDCAD,0xBF7FE579,0xBF7FEC90,0xBF7FF22E,
            0xBF7FF688,0xBF7FF9D0,0xBF7FFC32,0xBF7FFDDA,0xBF7FFEED,0xBF7FFF8F,0xBF7FFFDF,0xBF7FFFFC,
        }
    };
#if HCA_USE_SSE2
    // SSE2版: 4要素以上の段をベクトル化。演算(乗算・加減算)と順序はスカラー版と同じなので結果はビット単位で一致する。
    float *bufA = block, *bufB = wav1;
    for (unsigned int i = 0, count1 = 1, count2 = 0x40; i<7; ++i, count1 <<= 1, count2 >>= 1) {
        const float *src = bufA;
        float *dst = bufB;
        if (count2 == 1) {
            // dst[2j] = b+a, dst[2j+1] = a-b (4グループずつ)
            for (unsigned int j = 0; j<count1; j += 4) {
                __m128 x0 = _mm_loadu_ps(src + j * 2);
                __m128 x1 = _mm_loadu_ps(src + j * 2 + 4);
                __m128 a = _mm_shuffle_ps(x0, x1, _MM_SHUFFLE(2, 0, 2, 0));
                __m128 b = _mm_shuffle_ps(x0, x1, _MM_SHUFFLE(3, 1, 3, 1));
                __m128 sum = _mm_add_ps(b, a), dif = _mm_sub_ps(a, b);
                _mm_storeu_ps(dst + j * 2, _mm_unpacklo_ps(sum, dif));
                _mm_storeu_ps(dst + j * 2 + 4, _mm_unpackhi_ps(sum, dif));
            }
            float *w = bufA; bufA = bufB; bufB = w;
            continue;
        }
        if (count2 == 2) {
            // dst[4j..] = [b0+a0, b1+a1, a0-b0, a1-b1]
            for (unsigned int j = 0; j<count1; ++j) {
                __m128 x = _mm_loadu_ps(src + j * 4);
                __m128 a = _mm_shuffle_ps(x, x, _MM_SHUFFLE(2, 0, 2, 0));
                __m128 b = _mm_shuffle_ps(x, x, _MM_SHUFFLE(3, 1, 3, 1));
                _mm_storeu_ps(dst + j * 4, _mm_shuffle_ps(_mm_add_ps(b, a), _mm_sub_ps(a, b), _MM_SHUFFLE(1, 0, 1, 0)));
            }
            float *w = bufA; bufA = bufB; bufB = w;
            continue;
        }
        for (unsigned int j = 0; j<count1; ++j, src += count2 * 2, dst += count2 * 2) {
            float *d2 = dst + count2;
            if (count2 >= 4) {
                for (unsigned int k = 0; k<count2; k += 4) {
                    __m128 x0 = _mm_loadu_ps(src + k * 2);
                    __m128 x1 = _mm_loadu_ps(src + k * 2 + 4);
                    __m128 a = _mm_shuffle_ps(x0, x1, _MM_SHUFFLE(2, 0, 2, 0));
                    __m128 b = _mm_shuffle_ps(x0, x1, _MM_SHUFFLE(3, 1, 3, 1));
                    _mm_storeu_ps(dst + k, _mm_add_ps(b, a));
                    _mm_storeu_ps(d2 + k, _mm_sub_ps(a, b));
                }
            }
            else {
                for (unsigned int k = 0; k<count2; ++k) {
                    float a = src[k * 2];
                    float b = src[k * 2 + 1];
                    dst[k] = b + a;
                    d2[k] = a - b;
                }
            }
        }
        float *w = bufA; bufA = bufB; bufB = w;
    }
    for (unsigned int i = 0, count1 = 0x40, count2 = 1; i<7; ++i, count1 >>= 1, count2 <<= 1) {
        const float *c1 = (const float *)list1Int[i];
        const float *c2 = (const float *)list2Int[i];
        const float *s1 = bufA;
        float *d1 = bufB;
        if (count2 == 1) {
            // dst[2j] = a*c - b*e, dst[2j+1] = a*e + b*c (4グループずつ)
            for (unsigned int j = 0; j<count1; j += 4) {
                __m128 x0 = _mm_loadu_ps(s1 + j * 2);
                __m128 x1 = _mm_loadu_ps(s1 + j * 2 + 4);
                __m128 a = _mm_shuffle_ps(x0, x1, _MM_SHUFFLE(2, 0, 2, 0));
                __m128 b = _mm_shuffle_ps(x0, x1, _MM_SHUFFLE(3, 1, 3, 1));
                __m128 c = _mm_loadu_ps(c1 + j), e = _mm_loadu_ps(c2 + j);
                __m128 r1 = _mm_sub_ps(_mm_mul_ps(a, c), _mm_mul_ps(b, e));
                __m128 r2 = _mm_add_ps(_mm_mul_ps(a, e), _mm_mul_ps(b, c));
                _mm_storeu_ps(d1 + j * 2, _mm_unpacklo_ps(r1, r2));
                _mm_storeu_ps(d1 + j * 2 + 4, _mm_unpackhi_ps(r1, r2));
            }
            float *w = bufA; bufA = bufB; bufB = w;
            continue;
        }
        if (count2 == 2) {
            // dst[4j..] = [r1_0, r1_1, r2_1, r2_0] (2グループずつ)
            for (unsigned int j = 0; j<count1; j += 2) {
                __m128 x0 = _mm_loadu_ps(s1 + j * 4);
                __m128 x1 = _mm_loadu_ps(s1 + j * 4 + 4);
                __m128 a = _mm_shuffle_ps(x0, x1, _MM_SHUFFLE(1, 0, 1, 0));
                __m128 b = _mm_shuffle_ps(x0, x1, _MM_SHUFFLE(3, 2, 3, 2));
                __m128 c = _mm_loadu_ps(c1 + j * 2), e = _mm_loadu_ps(c2 + j * 2);
                __m128 r1 = _mm_sub_ps(_mm_mul_ps(a, c), _mm_mul_ps(b, e));
                __m128 r2 = _mm_add_ps(_mm_mul_ps(a, e), _mm_mul_ps(b, c));
                _mm_storeu_ps(d1 + j * 4, _mm_shuffle_ps(r1, r2, _MM_SHUFFLE(0, 1, 1, 0)));
                _mm_storeu_ps(d1 + j * 4 + 4, _mm_shuffle_ps(r1, r2, _MM_SHUFFLE(2, 3, 3, 2)));
            }
            float *w = bufA; bufA = bufB; bufB = w;
            continue;
        }
        for (unsigned int j = 0; j<count1; ++j, s1 += count2 * 2, d1 += count2 * 2, c1 += count2, c2 += count2) {
            const float *s2 = s1 + count2;
            float *d2 = d1 + count2 * 2 - 1;
            if (count2 >= 4) {
                for (unsigned int k = 0; k<count2; k += 4) {
                    __m128 a = _mm_loadu_ps(s1 + k);
                    __m128 b = _mm_loadu_ps(s2 + k);
                    __m128 c = _mm_loadu_ps(c1 + k);
                    __m128 e = _mm_loadu_ps(c2 + k);
                    _mm_storeu_ps(d1 + k, _mm_sub_ps(_mm_mul_ps(a, c), _mm_mul_ps(b, e)));
                    __m128 r = _mm_add_ps(_mm_mul_ps(a, e), _mm_mul_ps(b, c));
                    _mm_storeu_ps(d2 - k - 3, _mm_shuffle_ps(r, r, _MM_SHUFFLE(0, 1, 2, 3)));
                }
            }
            else {
                for (unsigned int k = 0; k<count2; ++k) {
                    float a = s1[k];
                    float b = s2[k];
                    float c = c1[k];
                    float e = c2[k];
                    d1[k] = a * c - b * e;
                    *(d2 - k) = a * e + b * c;
                }
            }
        }
        float *w = bufA; bufA = bufB; bufB = w;
    }

    // 窓掛け・重ね合わせ
    const float *win = (const float *)list3Int;
    float *prev = wav2;
    alignas(16) float tmp[0x80];
    const __m128 vol = _mm_set1_ps(volume), lo = _mm_set1_ps(-1.f), hi = _mm_set1_ps(1.f);
    for (unsigned int i = 0; i<0x40; i += 4) {
        __m128 v = _mm_mul_ps(vol, _mm_add_ps(_mm_mul_ps(_mm_loadu_ps(block + 0x40 + i), _mm_loadu_ps(win + i)), _mm_loadu_ps(prev + i)));
        _mm_store_ps(tmp + i, _mm_min_ps(hi, _mm_max_ps(lo, v))); // clamp()と同じ (NaNはそのまま)
    }
    for (unsigned int i = 0; i<0x40; i += 4) {
        __m128 rb = _mm_loadu_ps(block + 0x7C - i);
        rb = _mm_shuffle_ps(rb, rb, _MM_SHUFFLE(0, 1, 2, 3));   // block[0x7F-i .. 0x7C-i]
        __m128 v = _mm_mul_ps(vol, _mm_sub_ps(_mm_mul_ps(_mm_loadu_ps(win + 0x40 + i), rb), _mm_loadu_ps(prev + 0x40 + i)));
        _mm_store_ps(tmp + 0x40 + i, _mm_min_ps(hi, _mm_max_ps(lo, v)));
    }
    for (unsigned int i = 0; i<0x40; i += 4) {
        __m128 rb = _mm_loadu_ps(block + 0x3C - i);
        rb = _mm_shuffle_ps(rb, rb, _MM_SHUFFLE(0, 1, 2, 3));   // block[0x3F-i ..]
        __m128 rw = _mm_loadu_ps(win + 0x7C - i);
        rw = _mm_shuffle_ps(rw, rw, _MM_SHUFFLE(0, 1, 2, 3));   // win[0x7F-i ..]
        _mm_storeu_ps(prev + i, _mm_mul_ps(rb, rw));
        __m128 rw2 = _mm_loadu_ps(win + 0x3C - i);
        rw2 = _mm_shuffle_ps(rw2, rw2, _MM_SHUFFLE(0, 1, 2, 3)); // win[0x3F-i ..]
        _mm_storeu_ps(prev + 0x40 + i, _mm_mul_ps(rw2, _mm_loadu_ps(block + i)));
    }
    if (channelCount == 1) memcpy(wavebuffer, tmp, sizeof(tmp));
    else for (unsigned int i = 0; i<0x80; ++i) wavebuffer[i * channelCount] = tmp[i];
#else
    float *s, *d, *s1, *s2;
    s = block; d = wav1;
    for (unsigned int i = 0, count1 = 1, count2 = 0x40; i<7; ++i, count1 <<= 1, count2 >>= 1) {
        float *d1 = d;
        float *d2 = &d[count2];
        for (unsigned int j = 0; j<count1; ++j) {
            for (unsigned int k = 0; k<count2; ++k) {
                float a = *(s++);
                float b = *(s++);
                *(d1++) = b + a;
                *(d2++) = a - b;
            }
            d1 += count2;
            d2 += count2;
        }
        float *w = &s[-0x80]; s = d; d = w;
    }
    s = wav1; d = block;
    for (unsigned int i = 0, count1 = 0x40, count2 = 1; i<7; ++i, count1 >>= 1, count2 <<= 1) {
        float *list1Float = (float *)list1Int[i];
        float *list2Float = (float *)list2Int[i];
        float *s1 = s;
        float *s2 = &s[count2];
        float *d1 = d;
        float *d2 = &d1[count2 * 2 - 1];
        for (unsigned int j = 0; j<count1; ++j) {
            for (unsigned int k = 0; k<count2; ++k) {
                float a = *(s1++);
                float b = *(s2++);
                float c = *(list1Float++);
                float d = *(list2Float++);
                *(d1++) = a * c - b * d;
                *(d2--) = a * d + b * c;
            }
            s1 += count2;
            s2 += count2;
            d1 += count2;
            d2 += count2 * 3;
        }
        float *w = s; s = d; d = w;
    }
    
    s = (float *)list3Int;
    s1 = &block[0x40]; s2 = wav2;
    for (unsigned int i = 0; i<0x40; ++i, wavebuffer += channelCount)*(wavebuffer) = clamp(volume * (*(s1++)**(s++) + *(s2++)), -1.f, 1.f);
    for (unsigned int i = 0; i<0x40; ++i, wavebuffer += channelCount)*(wavebuffer) = clamp(volume * (*(s++)**(--s1) - *(s2++)), -1.f, 1.f);
    s2 = wav2;
    for (unsigned int i = 0; i<0x40; ++i)*(s2++) = *(--s1)**(--s);
    for (unsigned int i = 0; i<0x40; ++i)*(s2++) = *(--s)**(s1++);
#endif
}
