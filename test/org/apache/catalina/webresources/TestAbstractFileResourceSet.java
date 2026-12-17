/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.webresources;

import java.lang.reflect.Method;

import org.junit.Assert;
import org.junit.Test;

/*
 * CVE-2017-12617: on Windows, file names that end in ' ' or that contain '"',
 * '<' or '>' are known to cause problems for File#getCanonicalPath() and can
 * be used to bypass the checks in AbstractFileResourceSet#file() (e.g. a PUT
 * to "/test.jsp%20" creating "test.jsp"). The filter is only applied when
 * running on Windows so exercise the filter directly to test it on every
 * platform.
 */
public class TestAbstractFileResourceSet {

    @Test
    public void testInvalidWindowsFilenameTrailingSpace() throws Exception {
        Assert.assertTrue(isInvalidWindowsFilename("/test.jsp "));
        Assert.assertTrue(isInvalidWindowsFilename("/WEB-INF/test.jsp "));
        Assert.assertTrue(isInvalidWindowsFilename(" "));
    }

    @Test
    public void testInvalidWindowsFilenameQuote() throws Exception {
        Assert.assertTrue(isInvalidWindowsFilename("/test.jsp\""));
        Assert.assertTrue(isInvalidWindowsFilename("/te\"st.jsp"));
    }

    @Test
    public void testInvalidWindowsFilenameLessThan() throws Exception {
        Assert.assertTrue(isInvalidWindowsFilename("/test.jsp<"));
        Assert.assertTrue(isInvalidWindowsFilename("/te<st.jsp"));
    }

    @Test
    public void testInvalidWindowsFilenameGreaterThan() throws Exception {
        Assert.assertTrue(isInvalidWindowsFilename("/test.jsp>"));
        Assert.assertTrue(isInvalidWindowsFilename("/te>st.jsp"));
    }

    @Test
    public void testValidWindowsFilename() throws Exception {
        Assert.assertFalse(isInvalidWindowsFilename(""));
        Assert.assertFalse(isInvalidWindowsFilename("/"));
        Assert.assertFalse(isInvalidWindowsFilename("/test.jsp"));
        Assert.assertFalse(isInvalidWindowsFilename("/d1/test file.txt"));
        Assert.assertFalse(isInvalidWindowsFilename("/d1/"));
    }


    private static boolean isInvalidWindowsFilename(String name) throws Exception {
        Method m = AbstractFileResourceSet.class.getDeclaredMethod(
                "isInvalidWindowsFilename", String.class);
        m.setAccessible(true);
        return ((Boolean) m.invoke(new DirResourceSet(), name)).booleanValue();
    }
}
