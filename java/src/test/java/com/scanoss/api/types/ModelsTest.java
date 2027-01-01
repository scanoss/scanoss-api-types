// SPDX-License-Identifier: MIT
package com.scanoss.api.types;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.scanoss.api.types.model.CallNode;
import com.scanoss.api.types.model.ComponentResult;
import com.scanoss.api.types.model.ComponentsLicenseResponse;
import com.scanoss.api.types.model.FileResult;
import com.scanoss.api.types.model.MatchResult;
import com.scanoss.api.types.model.PQCClassification;
import com.scanoss.api.types.model.ScanEnvelope;
import org.junit.Test;

/**
 * Hand-written (not generated): pins what clients rely on, that the generated
 * models parse the API's responses and keep parsing them when the API adds a
 * field or an enum value.
 */
public class ModelsTest {

    private static final String COMPLETED = "{"
            + "\"scan_id\":\"018f7b2c-9a3e-7d41-8b6a-2c1d4e5f6a7b\","
            + "\"status\":\"completed\",\"files_total\":1,"
            + "\"result\":{"
            + "  \"server\":{\"api_version\":\"v0.66.0\",\"elapsed_ms\":12},"
            + "  \"files\":[{\"path\":\"src/cJSON.c\",\"source_hash\":\"a\",\"file_hash\":\"b\","
            + "    \"match_type\":\"file\",\"matches\":[{\"url_hash\":\"u1\",\"confidence\":\"HIGH\","
            + "      \"oss_file_path\":\"cJSON.c\",\"match_percentage\":100,"
            + "      \"input_line_ranges\":[{\"start_line\":1,\"end_line\":3143}]}]}],"
            + "  \"components\":{\"u1\":{\"component\":\"cjson\",\"vendor\":\"davegamble\",\"version\":\"v1.7.18\","
            + "    \"url\":\"https://github.com/davegamble/cjson\",\"rank\":1,\"purls\":[\"pkg:github/davegamble/cjson\"]}}"
            + "}}";

    @Test
    public void parsesACompletedScan() throws Exception {
        ScanEnvelope env = ScanEnvelope.fromJson(COMPLETED);
        assertEquals(ScanEnvelope.StatusEnum.COMPLETED, env.getStatus());

        FileResult file = env.getResult().getFiles().get(0);
        assertEquals("src/cJSON.c", file.getPath());
        assertEquals(FileResult.MatchTypeEnum.FILE, file.getMatchType());

        MatchResult match = file.getMatches().get(0);
        assertEquals(MatchResult.ConfidenceEnum.HIGH, match.getConfidence());
        assertEquals(Integer.valueOf(3143), match.getInputLineRanges().get(0).getEndLine());

        ComponentResult comp = env.getResult().getComponents().get(match.getUrlHash());
        assertEquals("pkg:github/davegamble/cjson", comp.getPurls().get(0));
    }

    @Test
    public void toleratesAFieldAddedByANewerApi() throws Exception {
        String newer = COMPLETED.replace("\"files_total\":1,", "\"files_total\":1,\"added_later\":{\"x\":1},");
        ScanEnvelope env = ScanEnvelope.fromJson(newer);
        assertEquals(Integer.valueOf(1), env.getFilesTotal());
    }

    @Test
    public void toleratesAnEnumValueAddedByANewerApi() throws Exception {
        String newer = COMPLETED.replace("\"status\":\"completed\"", "\"status\":\"archived\"");
        ScanEnvelope env = ScanEnvelope.fromJson(newer);
        assertEquals(ScanEnvelope.StatusEnum.UNKNOWN_DEFAULT_OPEN_API, env.getStatus());
    }

    @Test
    public void parsesALicensesBatchResponse() throws Exception {
        String body = "{\"components\":[{\"purl\":\"pkg:github/davegamble/cjson\",\"version\":\"v1.7.18\","
                + "\"licenses\":[{\"id\":\"MIT\",\"full_name\":\"MIT License\",\"is_spdx_approved\":true}]}],"
                + "\"status\":{\"status\":\"SUCCESS\",\"message\":\"ok\"}}";
        ComponentsLicenseResponse resp = ComponentsLicenseResponse.fromJson(body);
        assertNotNull(resp.getComponents());
        assertEquals("MIT", resp.getComponents().get(0).getLicenses().get(0).getId());
    }

    // A missing field means that nobody recorded the conditions. An empty list
    // means that the source has none.
    @Test
    public void tellsUnrecordedConditionsFromNone() throws Exception {
        String frame = "{\"function_name\":\"f\",\"canonical_signature\":\"f()\",\"return_type\":\"\",\"parameter_types\":[]%s}";
        CallNode unrecorded = CallNode.fromJson(String.format(frame, ""));
        assertNull(unrecorded.getConditions());
        assertTrue(!unrecorded.toJson().contains("conditions"));
        assertEquals(0, CallNode.fromJson(String.format(frame, ",\"conditions\":[]")).getConditions().size());
    }

    // A client tells an inferred NIST date from no NIST date, and reads the
    // responses of an API older than pqc.nist.
    @Test
    public void readsTheNistStatusOfAFinding() throws Exception {
        String block = "{\"status\":\"vulnerable\",\"dataset_version\":\"1.9.0\"%s}";
        PQCClassification inferred = PQCClassification.fromJson(String.format(block,
                ",\"deadline\":2027,\"nist\":{\"status\":\"deprecated\",\"basis\":\"inferred\",\"missing\":[\"curve\"]}"));
        assertEquals("deprecated", inferred.getNist().getStatus());
        assertEquals("inferred", inferred.getNist().getBasis());
        assertEquals("curve", inferred.getNist().getMissing().get(0));

        PQCClassification undated = PQCClassification.fromJson(String.format(block, ",\"nist\":{\"status\":\"undated\"}"));
        assertEquals("undated", undated.getNist().getStatus());
        assertNull(undated.getNist().getBasis());

        assertNull(PQCClassification.fromJson(String.format(block, "")).getNist());
    }
}
