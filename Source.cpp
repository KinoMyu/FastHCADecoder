
//--------------------------------------------------
// インクルード
//--------------------------------------------------
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "clHCA.h"
#include "HCADecodeService.h"

#include <stdlib.h>
#include <ctype.h>

#ifndef MAX_PATH
#define MAX_PATH 260
#endif

// 64ビット鍵の解析: "0x"付き→16進、数字のみ→10進、A～Fを含む→16進
static unsigned long long ParseKey64(const char *s) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) return strtoull(s + 2, NULL, 16);
    for (const char *p = s; *p; ++p) {
        if (!isdigit((unsigned char)*p)) return strtoull(s, NULL, 16);
    }
    return strtoull(s, NULL, 10);
}

//--------------------------------------------------
// メイン
//--------------------------------------------------
int main(int argc, char *argv[]) {

    // コマンドライン解析
    unsigned int count = 0;
    char *filenameOut = NULL;
    //bool decodeFlg=false;
    float volume = 1;
    unsigned int ciphKey1 = 0xBC731A85;
    unsigned int ciphKey2 = 0x0002B875;
    unsigned int subKey = 0;
    int mode = 16;
    int loop = 0;
    unsigned int threads = 0;
    bool info = false;
    bool decrypt = false;
    for (int i = 1; i<argc; ++i) {
        if (argv[i][0] == '-' || argv[i][0] == '/') {
            switch (argv[i][1]) {
            case 'o':if (i + 1<argc) { filenameOut = argv[++i]; }break;
                //case 'd':decodeFlg=true;break;
            case 'v':volume = (float)atof(argv[++i]); break;
            case 'a':if (i + 1<argc) { ciphKey1 = strtoul(argv[++i], NULL, 16); }break;
            case 'b':if (i + 1<argc) { ciphKey2 = strtoul(argv[++i], NULL, 16); }break;
            case 'k':if (i + 1<argc) {
                unsigned long long key = ParseKey64(argv[++i]);
                ciphKey1 = (unsigned int)(key & 0xFFFFFFFF);
                ciphKey2 = (unsigned int)(key >> 32);
            }break;
            case 's':if (i + 1<argc) { subKey = strtoul(argv[++i], NULL, 16); }break;
            case 'm':if (i + 1<argc) { mode = atoi(argv[++i]); }break;
            case 'l':if (i + 1<argc) { loop = atoi(argv[++i]); }break;
            case 't':if (i + 1<argc) { threads = atoi(argv[++i]); }break;
            case 'i':info = true; break;
            case 'c':decrypt = true; break;
            }
        }
        else if (*argv[i]) {
            argv[count++] = argv[i];
        }
    }

    //if(decodeFlg){

    // 入力チェック
    if (!count) {
        printf("Error: 入力ファイルを指定してください。\n");
        return -1;
    }

    HCADecodeService dec{ threads }; // Start decode service
    auto fileslist = new std::pair<std::string, std::pair<void*, size_t>>[count];

    // デコード
    for (unsigned int i = 0; i<count; ++i) {

        // 2つ目以降のファイルは、出力ファイル名オプションが無効
        if (i)filenameOut = NULL;

        // デフォルト出力ファイル名
        char path[MAX_PATH];
        if (!(filenameOut&&filenameOut[0])) {
            path[0] = '\0';
            strncat(path, argv[i], sizeof(path) - 1);
            char *d1 = strrchr(path, '\\');
            char *d2 = strrchr(path, '/');
            char *e = strrchr(path, '.');
            if (e && d1 < e && d2 < e)*e = '\0';
            strcat(path, ".wav");
            filenameOut = path;
        }

        // ヘッダ情報のみ表示
        if (info) {
            printf("%s のヘッダ情報\n", argv[i]);
            clHCA hca(0, 0);
            hca.PrintInfo(argv[i]);
            printf("\n");
        }

        // 復号化
        else if (decrypt) {
            printf("%s を復号化中...\n", argv[i]);
            clHCA hca(ciphKey1, ciphKey2, subKey);
            if (!hca.Decrypt(argv[i])) {
                printf("Error: 復号化に失敗しました。\n");
            }
        }

        // デコード
        else {
            printf("%s をデコード中...\n", argv[i]);
            auto wavout = dec.decode(argv[i], 0, ciphKey1, ciphKey2, subKey, volume, mode, loop);
            if (!wavout.first)
            {
                printf("Error: デコードに失敗しました。\n");
            }
            else
            {
                fileslist[i] = std::make_pair(std::string(filenameOut), wavout);
            }
        }
    }

    for (unsigned int i = 0; i < count; ++i)
    {
        if (!fileslist[i].second.first) continue; // -i/-c モード、またはデコード失敗
        printf("%s を書き込み中...\n", fileslist[i].first.c_str());
        FILE* outfile = fopen(fileslist[i].first.c_str(), "wb");
        if (!outfile)
        {
            printf("Error: WAVEファイルの作成に失敗しました。\n");
            dec.cancel_decode(fileslist[i].second.first);
        }
        else
        {
            dec.wait_on_request(fileslist[i].second.first);
            fwrite(fileslist[i].second.first, 1, fileslist[i].second.second, outfile);
            fclose(outfile);
        }
        operator delete(fileslist[i].second.first);
    }

    //}

    delete[] fileslist;

    return 0;
}
